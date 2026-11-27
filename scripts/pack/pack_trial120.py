#!/usr/bin/env python3
"""Pack NX789J stage2 trial-118a (BT Audio HAL BTAudioHALPlugin.driver + var_fs=hfs + dadamemlat=1):
  - Track A (Control Center): restore on-demand com.apple.siriactionsd.plist (ExitTimeOut=3,
    RunAtLoad=False, EnablePressuredExit=True, xpc.activity timers pruned) so iOS 26 ControlWidget
    AppIntent extensions (Calculator/Camera/BarcodeScanner/ControlCenterControls) render & launch.
  - Track B (Swift Concurrency 19.2 MHz clock fix): wire hotd_t116 + new kernel ioctl.
  - Step 29C-v5: <50ms irreversible shutdown OLED blank (zero 6s status-bar ghosting) + ~2s fast shutdown
    (256 KiB streaming UFS write + slot-header SYNC barrier + 30ms GPU slumber + 50ms PM quiesce + SB hook)
  - Step 27A: RedMagic physical slider -> native iOS 26 silent/ring Dynamic Island/capsule HUD via libredwood26_t112.dylib
  - Step 27B: Active cooling fan PM8550@1 LPG3 0x46=0x80 mask fix (boot 0% silent, 0x1ee hard-skipped)
  - Step 22 Stage 3: QCC2072 BT 5.4 -> RedwoodBT + Skywalk kpipe + Broadcom VSC shim + BlueTool + native bluetoothd
  - Step 23 Stage 2: SM8750 ADSP sensorspd FastRPC reverse-RPC + RO persist ext4 registry bridge
  - ZERO cmdline growth (886 B, +96 = 982 / 1024), strict payload <= 95,900,000 B.
"""
import argparse
import hashlib
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
REPO = BASE / "repo"
REPO_WIN = Path("/mnt/h/nx789j-hakios-ios26")
MKAPFS = REPO / "userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = REPO / "userland/tools/apfs/check-image.sh"
MKPAYLOAD = REPO / "base/xnuloader/mkpayload.py"
LOADER = BASE / "out/loader-nx789j.efi"
KERNEL = BASE / "out/mach.development.bcm2837"
STAGE2 = Path("/mnt/l/hakios-artifacts/nx789j/stage2")
PERIPH_DUMP = Path("/mnt/l/hakios-artifacts/nx789j/vendor-periph-dump")
GOLDEN_BOOT_CANDIDATES = (
    STAGE2 / "trial-15-input/boot.img",
    STAGE2 / "trial-111-input/boot.img",
    STAGE2 / "trial-110-input/boot.img",
    STAGE2 / "trial-109-input/boot.img",
)
STAGE_T71 = BASE / "tmp_test/stage2_trial71_root"
STAGE_T120 = BASE / "tmp_test/stage2_trial120_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
INIT_T118_BIN = BASE / "tmp_test/init_t118"
VAR_STORE_T118_BIN = BASE / "tmp_test/var_store_t118"
RTC_SYNC_T111_BIN = BASE / "tmp_test/rtc_sync_t111"
HOTD_T116_BIN = BASE / "tmp_test/hotd_t116"
BLUETOOL_T114_BIN = BASE / "tmp_test/bluetool_t114"
INJECT26_T112_DYLIB = BASE / "tmp_test/libredwood26_t112_b1.dylib"
SETTINGS_T113_DYLIB = BASE / "tmp_test/libredwood26_settings.dylib"
SENSORS_T114_DYLIB = BASE / "tmp_test/libredwood26_sensors_b1.dylib"
TWEAKS_T114_DYLIB = BASE / "tmp_test/libredwood-tweaks.dylib"
PANDORA_SINK_T116_BIN = BASE / "tmp_test/pandora_sink_t116"
POSTER_T116_DYLIB = BASE / "tmp_test/libredwood26_poster.dylib"
LOCATION_T117_DYLIB = BASE / "tmp_test/libredwood26_location.dylib"
TORCH_DYLIB = BASE / "tmp_test/libredwood-torch26.dylib"
CAMERA_AVTEST_BIN = BASE / "tmp_test/camera_avtest_stage4"
V53_RESOURCES_DIR = BASE / "tmp_test/CMCaptureResources/V53"
CAM_PLIST = REPO_WIN / "userland/com.apple.cameracaptured.plist"
XPC_SINK_PLIST = REPO_WIN / "userland/com.redwood.xpc-sink.plist"
ROOTFS_LAUNCH_DAEMONS_DIR = REPO / "ios26pro/rootfs/System/Library/LaunchDaemons"
ROOTFS_LAUNCH_ANGELS_DIR = REPO / "ios26pro/rootfs/System/Library/LaunchAngels"
ROOTFS_BTD_PLIST = ROOTFS_LAUNCH_DAEMONS_DIR / "com.apple.bluetoothd.plist"
ROOTFS_SIRIACTIONSD_PLIST = ROOTFS_LAUNCH_DAEMONS_DIR / "com.apple.siriactionsd.plist"
ROOTFS_BTAUDIOD_PLIST = ROOTFS_LAUNCH_DAEMONS_DIR / "com.apple.bluetoothaudiod.plist"
V53_JETSAM_SRC = ROOTFS_LAUNCH_DAEMONS_DIR / "com.apple.jetsamproperties.V53.plist"
V53_JETSAM_EXPECTED_SHA256 = "274d4e315ee57f070aff875060041db107a6bbf69eb245f41011f19aff61a2d0"
V53_JETSAM_EXPECTED_BYTES = 123338
HAPTIC_RAM_BIN = PERIPH_DUMP / "haptic_ram.bin"
AW882XX_ACF_BIN = PERIPH_DUMP / "aw882xx_acf.bin"
INJECT26_T96 = BASE / "tmp_test/libredwood26_t96.dylib"
REDWOOD_AUDIO_BIN = BASE / "tmp_test/RedwoodAudio"
REDWOOD_METAL_T120_BIN = BASE / "tmp_test/RedwoodMetal_t120"
TURNIP_T120_BIN = BASE / "tmp_test/libvulkan_freedreno_t120.dylib"
DEFAULT_OUT_DIR = STAGE2 / "trial-120-input"

PROFILES = {
    "cam_live": {
        "probe_args": "cam=5 mpss_probe=1 dadamic=3",
        "log_id": "t120cl",
        "purpose": "Trial-118a: Track A BTAudioHALPlugin.driver A2DP audio + var_fs=hfs native HFSX /private/var + dadamemlat=1 + trial-117v3 baseline",
    },
    "cam5": {
        "probe_args": "cam_probe=5 mpss_probe=1 dadamic=3",
        "log_id": "t120c5",
        "purpose": "Stage 3B-2 regression (OV50E40) on trial-117 baseline",
    },
    "cam4": {
        "probe_args": "cam_probe=4 mpss_probe=1 dadamic=3",
        "log_id": "t120c4",
        "purpose": "Stage 3B-1 regression (OV02F10) on trial-117 baseline",
    },
    "mpss4": {
        "probe_args": "cam_probe=1 mpss_probe=4 dadamic=3",
        "log_id": "t120m4",
        "purpose": "Baseband L3a regression on trial-117 baseline",
    },
}

UNUSED_LEGACY_DYLIBS = (
    "lib/libredwood-app.dylib",
    "lib/libredwood-fairplay.dylib",
    "lib/libredwood-media.dylib",
    "lib/libredwood-sb.dylib",
    "lib/libredwood-store.dylib",
    "lib/libredwood.dylib",
    "share/pattern.bin",
    "bin/metal_drv_test",
    "bin/triangle_app",
    "bin/metal_stubdev",
)

# Step 28C: all 122 .metallib migrated to system-zh.apfs via metallib_migrate_t114

# Keep com.apple.bluetoothuserd.plist & com.apple.bluetoothuiservice.plist unpruned for BT Stage 3 pairing UI (on-demand, 0 idle cost)
PRUNED_LAUNCH_DAEMONS = (
    "com.apple.photoanalysisd.plist",
    "com.apple.mediaanalysisd.plist",
    "com.apple.mediaanalysisd.service.plist",
    "com.apple.spotlight.IndexAgent.plist",
    "com.apple.spotlightknowledged.updater.plist",
    "com.apple.corespotlightservice.plist",
    "com.apple.intelligencecontextd.plist",
    "com.apple.intelligenceplatformd.plist",
    "com.apple.knowledgeconstructiond.plist",
    "com.apple.servicesintelligenced.plist",
    "com.apple.fitnessintelligenced.plist",
    "com.apple.callintelligenced.plist",
    "com.apple.privatecloudcomputed.plist",
    "com.apple.siriknowledged.plist",
    "com.apple.siriinferenced.plist",
    "com.apple.SiriTTSTrainingAgent.plist",
    "com.apple.sirittsd.plist",
    "com.apple.suggestd.plist",
    "com.apple.textunderstandingd.plist",
    "com.apple.textcomposerd.plist",
    "com.apple.duetexpertd.plist",
    "com.apple.coreduetd.plist",
    "com.apple.biomed.plist",
    "com.apple.biomesyncd.plist",
    "com.apple.atc.plist",
    "com.apple.mobilebackup2.plist",
    "com.apple.SecureBackupDaemon.plist",
    "com.apple.mobile.cache_delete_mobile_backup.plist",
    "com.apple.routined.plist",
    "com.apple.navd.plist",
    "com.apple.gamed.plist",
    "com.apple.gamesaved.plist",
    "com.apple.bookassetd.plist",
    "com.apple.bookdatastored.plist",
    "com.apple.CallHistorySyncHelper.plist",
    "com.apple.replicatord.plist",
    "com.apple.wcd.plist",
    "com.apple.nanoprefsyncd.plist",
    "com.apple.nanotimekitcompaniond.plist",
    "com.apple.watchpresenced.plist",
    "com.apple.CarPlayApp.plist",
    "com.apple.tipsd.plist",
    "com.apple.newsd.plist",
    "com.apple.watchlistd.plist",
    "com.apple.triald.plist",
    "com.apple.analyticsd.plist",
    "com.apple.audioanalyticsd.plist",
    "com.apple.geoanalyticsd.plist",
    "com.apple.perfdiagsselfenabled.plist",
    "com.apple.symptomsd-diag.plist",
    "com.apple.symptomsd.distributed.plist",
    "com.apple.sysdiagnose.plist",
    "com.apple.sysdiagnose.darwinos.plist",
    "com.apple.diagnosticextensionsd.plist",
    "com.apple.diagnosticspushd.plist",
    "com.apple.diagnosticservicesd.plist",
    "com.apple.ScreenTimeAgent.plist",
    "com.apple.ScreenTimeSettingsAgent.plist",
    "com.apple.cloudphotod.plist",
    "com.apple.bird.plist",
    "com.apple.cloudd.plist",
    "com.apple.icloud.findmydeviced.plist",
    "com.apple.icloud.fmflocatord.plist",
    "com.apple.cloudpaird.plist",
    # Step 29C: hardware-less NFC Secure Element daemon (ExitTimeOut=40s)
    "com.apple.seld.plist",
    # Step 29C-v4: hardware-less AppleBasebandManager helper (ExitTimeOut=12s)
    "com.apple.abm-helper.plist",
    # Step 31 (trial-113): Settings panic/hang/crash-loop elimination
    "com.apple.driverkitd.plist",
    "com.apple.powerlogHelperd.plist",
    "com.apple.carkitd.plist",
    # Step 25 Stage 2B (trial-117): hardware-less AppleBaseband/SPUGNSS gpsd
    "com.apple.gpsd.plist",
)

PROTECTED_LAUNCH_DAEMONS = (
    "com.apple.SpringBoard.plist",
    "com.apple.backboardd.plist",
    "com.apple.runningboardd.plist",
    "com.apple.wifid.plist",
    "com.apple.bluetoothd.plist",
    "com.apple.bluetoothaudiod.plist",
    "com.apple.BlueTool.plist",
    "com.apple.audiomxd.plist",
    "com.apple.cameracaptured.plist",
    "com.apple.deferredmediad.plist",
    "com.apple.assetsd.plist",
    "com.apple.photos.ImageConversionService.plist",
    "com.apple.TextInput.kbd.plist",
    "com.apple.batteryintelligenced.plist",
    "com.apple.contextstored.plist",
    "com.apple.calaccessd.plist",
    "com.apple.iconservices.iconservicesagent.plist",
    "com.apple.chronod.plist",
    "com.apple.siriactionsd.plist",
    "com.apple.locationd.plist",
    "com.apple.securityd.plist",
    "com.apple.trustd.plist",
    "com.apple.nsurlsessiond.plist",
    "com.apple.mediaplaybackd.plist",
    "com.apple.containermanagerd.plist",
    "com.apple.lsd.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.configd.plist",
    "com.apple.cfprefsd.xpc.daemon.plist",
    "com.apple.distnoted.xpc.daemon.plist",
    "com.apple.fseventsd.plist",
    "com.apple.logd.plist",
    "com.apple.mobile.usermanagerd.plist",
    "com.apple.powerd.plist",
    "com.apple.nanoregistryd.plist",
    "com.apple.nanoregistrylaunchd.plist",
    "com.apple.jetsamproperties.V53.plist",
    "com.redwood.hotd.plist",
    "com.redwood.varstore.plist",
    "com.redwood.rtcsync.plist",
    "com.redwood.thermald.plist",
    "com.redwood.xpc-sink.plist",
    "com.redwood.jb.plist",
    "com.redwood.sshd.plist",
)

PROTECTED_LAUNCH_ANGELS = (
    "com.apple.PosterBoard.plist",
    "com.apple.InputUI.plist",
    "com.apple.AccessibilityUIServer.plist",
    "com.apple.MediaRemoteUI.plist",
    "com.apple.ClockAngel.plist",
    "com.apple.CameraOverlayAngel.plist",
    "com.apple.LocalAuthenticationUIService.plist",
    "com.apple.UIKit.OverlayUI.plist",
)

REDWOOD_JETSAM_PROTECTED = (
    "com.redwood.hotd.plist",
    "com.redwood.varstore.plist",
    "com.redwood.rtcsync.plist",
    "com.redwood.thermald.plist",
)

sys.path.insert(0, str(BASE))
sys.path.insert(0, "/mnt/h/UniXNU/scripts")
import pack_nx789j_bootimg  # noqa: E402
from unixnu import vendor_boot  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "userland"))
from metallib_migrate_t114 import prune_ramdisk_metallibs  # noqa: E402
from build_jb_t114 import stage_jb_into_ramdisk  # noqa: E402
from build_location_t117 import stage_location_into_ramdisk  # noqa: E402
from build_btaudio_t118 import stage_btaudio_into_ramdisk  # noqa: E402


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


SIRIACTIONSD_PRUNED_XPC_ACTIVITIES = (
    "com.apple.siriactionsd.RemoteQuarantineUpdate",
    "com.apple.siriactionsd.ShortcutsDailyMetricCheckIn",
    "com.apple.siriactionsd.ShortcutsWeeklyMetricCheckIn",
    "com.apple.siriactionsd.TriggersEnabledBootNotification",
)


def configure_siriactionsd_plist(raw_bytes: bytes) -> tuple[bytes, list[str]]:
    """Configure stock com.apple.siriactionsd.plist for on-demand ControlWidget AppIntents.

    Sets ExitTimeOut=3, RunAtLoad=False, EnablePressuredExit=True, clears Disabled,
    and strips LaunchEvents/com.apple.xpc.activity background CloudKit/metrics timers
    while preserving com.apple.siri.VoiceShortcuts.xpc and event matchers.
    """
    d = plistlib.loads(raw_bytes)
    assert isinstance(d, dict), "com.apple.siriactionsd.plist must be a dict"
    d.pop("Disabled", None)
    d["RunAtLoad"] = False
    d["EnablePressuredExit"] = True
    d["ExitTimeOut"] = 3

    mach = d.get("MachServices") or {}
    assert isinstance(mach, dict) and "com.apple.siri.VoiceShortcuts.xpc" in mach, (
        "com.apple.siriactionsd.plist missing com.apple.siri.VoiceShortcuts.xpc"
    )
    assert d.get("ProgramArguments") == [
        "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/Support/siriactionsd"
    ], f"unexpected siriactionsd ProgramArguments: {d.get('ProgramArguments')!r}"
    assert d.get("UserName") == "mobile", f"unexpected siriactionsd UserName: {d.get('UserName')!r}"

    removed_activities: list[str] = []
    le = d.get("LaunchEvents")
    if isinstance(le, dict):
        le = dict(le)
        xpc_act = le.pop("com.apple.xpc.activity", None)
        if isinstance(xpc_act, dict):
            removed_activities = sorted(str(k) for k in xpc_act.keys())
        if le:
            d["LaunchEvents"] = le
        else:
            d.pop("LaunchEvents", None)

    return plistlib.dumps(d, fmt=plistlib.FMT_XML, sort_keys=True), removed_activities


def parse_xnup(blob: bytes):
    magic, size = struct.unpack_from("<II", blob, 0)
    assert magic == 0x50554E58
    pos = 8
    entries = {}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\0", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos:pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest(), data)
        pos += (esz + 15) & ~15
    return entries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=tuple(PROFILES.keys()), default="cam_live")
    ap.add_argument("--skip-kernel", action="store_true", help="Reuse existing compiled kernel")
    ap.add_argument("--sound-below", type=int, default=None, help="Optional sound_below in eighths of a dB")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory")
    ap.add_argument("--loader-bin", type=Path, default=LOADER, help="Compiled UEFI loader-nx789j.efi path")
    ap.add_argument("--kernel-bin", type=Path, default=KERNEL, help="Compiled XNU kernel path")
    ap.add_argument("--init-bin", type=Path, default=INIT_T118_BIN, help="Compiled & signed init_t118 binary path")
    ap.add_argument("--var-store-bin", type=Path, default=VAR_STORE_T118_BIN, help="Compiled & signed var_store_t118 binary path")
    ap.add_argument("--rtc-sync-bin", type=Path, default=RTC_SYNC_T111_BIN, help="Compiled & signed rtc_sync_t111 binary path")
    ap.add_argument("--hotd-bin", type=Path, default=HOTD_T116_BIN, help="Compiled & signed hotd_t116 binary path")
    ap.add_argument("--bluetool-bin", type=Path, default=BLUETOOL_T114_BIN, help="Compiled & signed bluetool_t114 binary path")
    ap.add_argument("--inject-t112-dylib", type=Path, default=INJECT26_T112_DYLIB, help="Compiled & signed libredwood26_t112.dylib path")
    ap.add_argument("--settings-dylib", type=Path, default=SETTINGS_T113_DYLIB, help="Compiled & signed libredwood26_settings.dylib path")
    ap.add_argument("--sensors-dylib", type=Path, default=SENSORS_T114_DYLIB, help="Compiled & signed libredwood26_sensors.dylib path")
    ap.add_argument("--tweaks-dylib", type=Path, default=TWEAKS_T114_DYLIB, help="Compiled & signed fat libredwood-tweaks.dylib path")
    ap.add_argument("--pandora-sink-bin", type=Path, default=PANDORA_SINK_T116_BIN, help="Compiled & signed pandora_sink_t116 binary path")
    ap.add_argument("--poster-dylib", type=Path, default=POSTER_T116_DYLIB, help="Compiled & signed libredwood26_poster.dylib path")
    ap.add_argument("--location-dylib", type=Path, default=LOCATION_T117_DYLIB, help="Compiled & signed libredwood26_location.dylib path")
    ap.add_argument("--ssh-authorized-keys", type=Path, default=None, help="Optional SSH public key file for /var/root/.ssh/authorized_keys")
    ap.add_argument("--torch-dylib", type=Path, default=TORCH_DYLIB, help="Compiled & signed libredwood-torch26.dylib path")
    ap.add_argument("--redwood-metal-bin", type=Path, default=REDWOOD_METAL_T120_BIN, help="Compiled & signed RedwoodMetal_t120 binary path")
    ap.add_argument("--turnip-bin", type=Path, default=TURNIP_T120_BIN, help="Compiled & signed libvulkan_freedreno_t120.dylib path")
    ap.add_argument("--var-watch-secs", type=int, default=600, help="Periodic var_store watch save interval in seconds (0 = shutdown-only)")
    ap.add_argument("--fb-power-arg", type=int, choices=(0, 1, 2), default=None, help="Optional explicit fb_power=N boot-arg")
    ap.add_argument("--psci-poweroff-arg", type=int, choices=(0, 1, 2), default=None, help="Optional explicit psci_poweroff=N boot-arg")
    ap.add_argument("--periph-probe-arg", type=int, choices=(0, 1), default=None, help="Optional explicit periph_probe=N boot-arg")
    ap.add_argument("--var-fs", choices=("hfs", "ramfs"), default="hfs", help="Select /private/var filesystem mode (default: hfs)")
    ap.add_argument("--dadamemlat", type=int, choices=(0, 1), default=0, help="Enable SM8750 dadamemlat=1 governor (default: 0; NX789J CPUCP COMMON_EV_MAP NOT_SUPPORTED)")
    args = ap.parse_args()
    prof = PROFILES[args.profile]
    out_dir = args.out_dir
    loader_bin = args.loader_bin
    kernel_bin = args.kernel_bin
    init_bin = args.init_bin
    var_store_bin = args.var_store_bin
    rtc_sync_bin = args.rtc_sync_bin
    hotd_bin = args.hotd_bin
    bluetool_bin = args.bluetool_bin
    inject_t112_dylib = args.inject_t112_dylib
    settings_dylib = args.settings_dylib
    sensors_dylib = args.sensors_dylib
    tweaks_dylib = args.tweaks_dylib
    pandora_sink_bin = args.pandora_sink_bin
    poster_dylib = args.poster_dylib
    location_dylib = args.location_dylib
    torch_dylib = args.torch_dylib
    redwood_metal_bin = args.redwood_metal_bin
    turnip_bin = args.turnip_bin
    assert args.var_watch_secs >= 0, f"invalid --var-watch-secs: {args.var_watch_secs}"

    assert STAGE_T71.is_dir(), f"missing {STAGE_T71}"
    assert kernel_bin.is_file(), f"missing {kernel_bin}"
    assert loader_bin.is_file(), f"missing {loader_bin}"
    assert FONT_LOAD_BIN.is_file(), f"missing {FONT_LOAD_BIN}"
    assert init_bin.is_file(), f"missing {init_bin}"
    assert var_store_bin.is_file(), f"missing {var_store_bin}"
    assert rtc_sync_bin.is_file(), f"missing {rtc_sync_bin}"
    assert hotd_bin.is_file(), f"missing {hotd_bin}"
    assert bluetool_bin.is_file(), f"missing {bluetool_bin}"
    assert inject_t112_dylib.is_file(), f"missing {inject_t112_dylib}"
    assert settings_dylib.is_file(), f"missing {settings_dylib}"
    assert sensors_dylib.is_file(), f"missing {sensors_dylib}"
    assert tweaks_dylib.is_file(), f"missing {tweaks_dylib}"
    assert pandora_sink_bin.is_file(), f"missing {pandora_sink_bin}"
    assert poster_dylib.is_file(), f"missing {poster_dylib}"
    assert location_dylib.is_file(), f"missing {location_dylib}"
    assert ROOTFS_BTAUDIOD_PLIST.is_file(), f"missing {ROOTFS_BTAUDIOD_PLIST}"
    assert redwood_metal_bin.is_file(), f"missing {redwood_metal_bin}"
    assert turnip_bin.is_file(), f"missing {turnip_bin}"
    assert torch_dylib.is_file(), f"missing {torch_dylib}"
    assert CAMERA_AVTEST_BIN.is_file(), f"missing {CAMERA_AVTEST_BIN}"
    assert V53_RESOURCES_DIR.is_dir(), f"missing {V53_RESOURCES_DIR}"
    assert ROOTFS_LAUNCH_ANGELS_DIR.is_dir(), f"missing {ROOTFS_LAUNCH_ANGELS_DIR}"
    assert ROOTFS_BTD_PLIST.is_file(), f"missing {ROOTFS_BTD_PLIST}"
    assert ROOTFS_SIRIACTIONSD_PLIST.is_file(), f"missing {ROOTFS_SIRIACTIONSD_PLIST}"
    assert CAM_PLIST.is_file(), f"missing {CAM_PLIST}"
    assert XPC_SINK_PLIST.is_file(), f"missing {XPC_SINK_PLIST}"
    assert V53_JETSAM_SRC.is_file(), f"missing {V53_JETSAM_SRC}"
    assert HAPTIC_RAM_BIN.is_file(), f"missing {HAPTIC_RAM_BIN}"
    assert AW882XX_ACF_BIN.is_file(), f"missing {AW882XX_ACF_BIN}"
    assert INJECT26_T96.is_file(), f"missing {INJECT26_T96}"
    assert REDWOOD_AUDIO_BIN.is_file(), f"missing {REDWOOD_AUDIO_BIN}"

    assert not (set(PRUNED_LAUNCH_DAEMONS) & set(PROTECTED_LAUNCH_DAEMONS)), "prune/protect list overlap!"
    v53_plists = sorted(V53_RESOURCES_DIR.glob("*.plist"))
    assert len(v53_plists) == 19, f"expected 19 V53 plists, got {len(v53_plists)}"

    hraw = HAPTIC_RAM_BIN.read_bytes()
    assert len(hraw) == 1049 and ((hraw[0] << 8) | hraw[1]) == (sum(hraw[2:]) & 0xFFFF) == 0xC08D
    araw = AW882XX_ACF_BIN.read_bytes()
    assert len(araw) == 2016 and araw[4:9] == b"A1901", f"unexpected aw882xx_acf.bin ({len(araw)} B)"

    out_dir.mkdir(parents=True, exist_ok=True)
    if STAGE_T120.exists():
        shutil.rmtree(STAGE_T120)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T120)], check=True)
    ml_prune_info = prune_ramdisk_metallibs(STAGE_T120)
    print(f"Step 28C ramdisk metallib prune: {ml_prune_info}")

    shutil.copy2(HAPTIC_RAM_BIN, STAGE_T120 / "fw/haptic_ram.bin")
    os.chmod(STAGE_T120 / "fw/haptic_ram.bin", 0o644)
    shutil.copy2(AW882XX_ACF_BIN, STAGE_T120 / "fw/aw882xx_acf.bin")
    os.chmod(STAGE_T120 / "fw/aw882xx_acf.bin", 0o644)

    shutil.copy2(INJECT26_T96, STAGE_T120 / "lib/libredwood26.dylib")
    os.chmod(STAGE_T120 / "lib/libredwood26.dylib", 0o755)
    shutil.copy2(inject_t112_dylib, STAGE_T120 / "lib/libredwood26_t112.dylib")
    os.chmod(STAGE_T120 / "lib/libredwood26_t112.dylib", 0o755)
    shutil.copy2(settings_dylib, STAGE_T120 / "lib/libredwood26_settings.dylib")
    os.chmod(STAGE_T120 / "lib/libredwood26_settings.dylib", 0o755)
    shutil.copy2(sensors_dylib, STAGE_T120 / "lib/libredwood26_sensors.dylib")
    os.chmod(STAGE_T120 / "lib/libredwood26_sensors.dylib", 0o755)
    shutil.copy2(poster_dylib, STAGE_T120 / "lib/libredwood26_poster.dylib")
    os.chmod(STAGE_T120 / "lib/libredwood26_poster.dylib", 0o755)
    shutil.copy2(REDWOOD_AUDIO_BIN, STAGE_T120 / "lib/RedwoodAudio.driver/RedwoodAudio")
    os.chmod(STAGE_T120 / "lib/RedwoodAudio.driver/RedwoodAudio", 0o755)
    shutil.copy2(redwood_metal_bin, STAGE_T120 / "lib/RedwoodMetal.bundle/RedwoodMetal")
    os.chmod(STAGE_T120 / "lib/RedwoodMetal.bundle/RedwoodMetal", 0o755)
    shutil.copy2(turnip_bin, STAGE_T120 / "lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib")
    os.chmod(STAGE_T120 / "lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib", 0o755)

    for dead_rel in UNUSED_LEGACY_DYLIBS:
        p = STAGE_T120 / dead_rel
        if p.is_file():
            p.unlink()
    tunings_dir = STAGE_T120 / "tunings"
    if tunings_dir.exists():
        shutil.rmtree(tunings_dir)

    assert not (STAGE_T120 / "frameworks").exists(), "Step 28C: ramdisk /frameworks must be pruned!"
    assert (STAGE_T120 / "metallib-cache/System/Library").is_symlink(), "Step 28C: /metallib-cache redirect missing!"

    shutil.copy2(init_bin, STAGE_T120 / "sbin/init")
    os.chmod(STAGE_T120 / "sbin/init", 0o755)
    shutil.copy2(var_store_bin, STAGE_T120 / "bin/var_store")
    os.chmod(STAGE_T120 / "bin/var_store", 0o755)
    shutil.copy2(rtc_sync_bin, STAGE_T120 / "bin/rtc_sync")
    os.chmod(STAGE_T120 / "bin/rtc_sync", 0o755)
    shutil.copy2(hotd_bin, STAGE_T120 / "bin/hotd")
    os.chmod(STAGE_T120 / "bin/hotd", 0o755)
    shutil.copy2(bluetool_bin, STAGE_T120 / "bin/bluetool")
    os.chmod(STAGE_T120 / "bin/bluetool", 0o755)
    shutil.copy2(pandora_sink_bin, STAGE_T120 / "bin/pandora_sink")
    os.chmod(STAGE_T120 / "bin/pandora_sink", 0o755)
    shutil.copy2(CAMERA_AVTEST_BIN, STAGE_T120 / "bin/camera_avtest")
    os.chmod(STAGE_T120 / "bin/camera_avtest", 0o755)
    shutil.copy2(torch_dylib, STAGE_T120 / "lib/libredwood-torch26.dylib")
    os.chmod(STAGE_T120 / "lib/libredwood-torch26.dylib", 0o755)

    v53_dst = STAGE_T120 / "lib/CMCaptureResources/V53"
    if v53_dst.exists():
        shutil.rmtree(v53_dst)
    v53_dst.mkdir(parents=True, exist_ok=True)
    for pf in v53_plists:
        dst_pf = v53_dst / pf.name
        shutil.copy2(pf, dst_pf)
        os.chmod(dst_pf, 0o644)
    assert len(list(v53_dst.glob("*.plist"))) == 19

    shutil.copy2(FONT_LOAD_BIN, STAGE_T120 / "bin/font_load")
    os.chmod(STAGE_T120 / "bin/font_load", 0o755)
    (STAGE_T120 / "etc/rc").write_text(
        "# Restore offline wall-clock offset (Step 24), run GPU smoke test, load fonts, and register Metal before launchd.\n"
        "/redwood/bin/rtc_sync restore\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T120 / "etc/rc", 0o755)

    ld_dir = STAGE_T120 / "LaunchDaemons"
    cam_dst = ld_dir / "com.apple.cameracaptured.plist"
    shutil.copy2(CAM_PLIST, cam_dst)
    os.chmod(cam_dst, 0o644)

    # Step 22 Stage 3: native com.apple.bluetoothd.plist (from stock rootfs + H4:POSIX/ACI BT env + ExitTimeOut=5)
    btd_dict = plistlib.loads(ROOTFS_BTD_PLIST.read_bytes())
    btd_env = dict(btd_dict.get("EnvironmentVariables") or {})
    btd_env["OS_ACTIVITY_ENABLE_DYNAMIC"] = "1"
    btd_env["BT_HCI_TRANSPORT"] = "H4:POSIX"
    btd_env["BT_CHIP"] = "ACI BT"
    btd_dict["EnvironmentVariables"] = btd_env
    btd_dict["RunAtLoad"] = True
    btd_dict["KeepAlive"] = {"SuccessfulExit": False}
    btd_dict["ExitTimeOut"] = 5
    btd_dst = ld_dir / "com.apple.bluetoothd.plist"
    btd_dst.write_bytes(plistlib.dumps(btd_dict, fmt=plistlib.FMT_XML, sort_keys=True))
    os.chmod(btd_dst, 0o644)

    # Trial-117 Track A: restore on-demand com.apple.siriactionsd.plist (ExitTimeOut=3, xpc.activity pruned)
    sa_raw, sa_removed_activities = configure_siriactionsd_plist(ROOTFS_SIRIACTIONSD_PLIST.read_bytes())
    assert sa_removed_activities == sorted(SIRIACTIONSD_PRUNED_XPC_ACTIVITIES), (
        f"unexpected siriactionsd pruned xpc activities: {sa_removed_activities}"
    )
    sa_dst = ld_dir / "com.apple.siriactionsd.plist"
    sa_dst.write_bytes(sa_raw)
    os.chmod(sa_dst, 0o644)

    # Trial-117 Track 2: restore on-demand com.apple.bluetoothaudiod.plist (RunAtLoad=False, ExitTimeOut=3)
    bta_dict = plistlib.loads(ROOTFS_BTAUDIOD_PLIST.read_bytes())
    bta_dict.pop("Disabled", None)
    bta_dict["RunAtLoad"] = False
    bta_dict["EnablePressuredExit"] = True
    bta_dict["ExitTimeOut"] = 3
    bta_dst = ld_dir / "com.apple.bluetoothaudiod.plist"
    bta_dst.write_bytes(plistlib.dumps(bta_dict, fmt=plistlib.FMT_XML, sort_keys=True))
    os.chmod(bta_dst, 0o644)

    # Step 22 Stage 3: update com.apple.BlueTool.plist to launch /redwood/bin/bluetool as root (ExitTimeOut=3)
    bt_tool_dst = ld_dir / "com.apple.BlueTool.plist"
    assert bt_tool_dst.is_file(), f"missing {bt_tool_dst}"
    bt_tool_dict = plistlib.loads(bt_tool_dst.read_bytes())
    bt_tool_dict["ProgramArguments"] = ["/redwood/bin/bluetool"]
    bt_tool_dict["UserName"] = "root"
    bt_tool_dict["ExitTimeOut"] = 3
    bt_tool_dict.pop("ThrottleInterval", None)
    bt_tool_dst.write_bytes(plistlib.dumps(bt_tool_dict, fmt=plistlib.FMT_XML, sort_keys=True))
    os.chmod(bt_tool_dst, 0o644)

    # Step 24: com.redwood.rtcsync.plist
    rtcsync_plist = {
        "Label": "com.redwood.rtcsync",
        "ProgramArguments": ["/redwood/bin/rtc_sync", "watch", "30"],
        "RunAtLoad": True,
        "ExitTimeOut": 5,
        "EnablePressuredExit": False,
        "StandardOutPath": "/dev/console",
        "StandardErrorPath": "/dev/console",
        "UserName": "root",
    }
    (ld_dir / "com.redwood.rtcsync.plist").write_bytes(
        plistlib.dumps(rtcsync_plist, fmt=plistlib.FMT_XML, sort_keys=True)
    )
    os.chmod(ld_dir / "com.redwood.rtcsync.plist", 0o644)

    # Verbatim stock com.apple.jetsamproperties.V53.plist
    v53_jetsam_dst = ld_dir / "com.apple.jetsamproperties.V53.plist"
    shutil.copy2(V53_JETSAM_SRC, v53_jetsam_dst)
    os.chmod(v53_jetsam_dst, 0o644)
    v53_jetsam_sha = sha256_file(v53_jetsam_dst)
    assert v53_jetsam_dst.stat().st_size == V53_JETSAM_EXPECTED_BYTES
    assert v53_jetsam_sha == V53_JETSAM_EXPECTED_SHA256
    assert v53_jetsam_dst.read_bytes() == V53_JETSAM_SRC.read_bytes()

    # Protect Redwood daemons & configure var_store watcher (ExitTimeOut=45 for SIGTERM save-before-exit)
    for rname in REDWOOD_JETSAM_PROTECTED:
        rp = ld_dir / rname
        assert rp.is_file(), f"missing redwood plist: {rp}"
        rd = plistlib.loads(rp.read_bytes())
        rd["EnablePressuredExit"] = False
        rd["JetsamProperties"] = {
            "JetsamPriority": 140,
            "JetsamMemoryLimit": 128,
            "ActiveSoftMemoryLimit": 128,
            "InactiveHardMemoryLimit": 128,
        }
        if rname == "com.redwood.varstore.plist":
            prog = ["/redwood/bin/var_store", "watch"]
            if args.var_watch_secs > 0:
                prog.append(str(args.var_watch_secs))
            rd["ProgramArguments"] = prog
            rd["RunAtLoad"] = True
            rd["ExitTimeOut"] = 45
        rp.write_bytes(plistlib.dumps(rd, fmt=plistlib.FMT_XML, sort_keys=True))
        os.chmod(rp, 0o644)

    vs_plist = plistlib.loads((ld_dir / "com.redwood.varstore.plist").read_bytes())
    expected_vs_prog = ["/redwood/bin/var_store", "watch"] + ([str(args.var_watch_secs)] if args.var_watch_secs > 0 else [])
    assert vs_plist["ProgramArguments"] == expected_vs_prog
    assert vs_plist["RunAtLoad"] is True
    assert vs_plist["EnablePressuredExit"] is False
    assert vs_plist["ExitTimeOut"] == 45
    assert vs_plist["JetsamProperties"]["JetsamPriority"] == 140

    # Prune 70 hardware-less background daemons (keeping bluetoothuserd/bluetoothuiservice & siriactionsd)
    pruned_count = 0
    pruned_bytes = 0
    for pname in PRUNED_LAUNCH_DAEMONS:
        pp = ld_dir / pname
        if pp.is_file():
            pruned_bytes += pp.stat().st_size
            pp.unlink()
            pruned_count += 1
    assert pruned_count == len(PRUNED_LAUNCH_DAEMONS), (
        f"expected to prune {len(PRUNED_LAUNCH_DAEMONS)} daemons, pruned {pruned_count}"
    )
    assert not (ld_dir / "com.apple.seld.plist").exists()
    assert not (ld_dir / "com.apple.abm-helper.plist").exists()
    assert not (ld_dir / "com.apple.driverkitd.plist").exists()
    assert not (ld_dir / "com.apple.powerlogHelperd.plist").exists()
    assert not (ld_dir / "com.apple.carkitd.plist").exists()

    # Split 31 stock LaunchAngels into /LaunchAngels
    la_dir = STAGE_T120 / "LaunchAngels"
    if la_dir.exists():
        shutil.rmtree(la_dir)
    la_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(la_dir, 0o755)
    rootfs_angel_names = sorted(p.name for p in ROOTFS_LAUNCH_ANGELS_DIR.glob("*.plist"))
    assert len(rootfs_angel_names) >= 31
    moved_angels = []
    for aname in rootfs_angel_names:
        src_p = ld_dir / aname
        if src_p.is_file():
            dst_p = la_dir / aname
            shutil.move(str(src_p), str(dst_p))
            os.chmod(dst_p, 0o644)
            moved_angels.append(aname)
    assert len(moved_angels) == 31
    assert not [p for p in PROTECTED_LAUNCH_ANGELS if not (la_dir / p).is_file()]
    assert not [p for p in moved_angels if (ld_dir / p).exists()]

    # Install on-demand xpc-sink (removing com.apple.bluetooth.xpc & com.apple.BTAudioHALPlugin.xpc now owned by bluetoothd)
    assert (STAGE_T120 / "bin/pandora_sink").is_file()
    sink_dict = plistlib.loads(XPC_SINK_PLIST.read_bytes())
    sink_ms = dict(sink_dict.get("MachServices") or {})
    sink_ms.pop("com.apple.bluetooth.xpc", None)
    sink_ms.pop("com.apple.BTAudioHALPlugin.xpc", None)
    sink_dict["MachServices"] = sink_ms
    sink_raw = plistlib.dumps(sink_dict, fmt=plistlib.FMT_XML, sort_keys=True)
    assert b"commcenter" not in sink_raw.lower()
    sink_dst = ld_dir / "com.redwood.xpc-sink.plist"
    sink_dst.write_bytes(sink_raw)
    os.chmod(sink_dst, 0o644)
    sink_services = set(sink_ms.keys())
    assert "com.apple.bluetooth.xpc" not in sink_services
    assert "com.apple.BTAudioHALPlugin.xpc" not in sink_services
    assert sink_dict.get("RunAtLoad") is False

    # (LaunchDaemon protection & MachServices collision check runs after Step 32 JB staging)

    # Wire inject.conf: keep t96 libredwood26.dylib untouched + append torch26 + companion libredwood26_t112.dylib for SpringBoard
    inject_path = STAGE_T120 / "etc/inject.conf"
    inject_txt = inject_path.read_text(errors="replace").strip()
    inject_txt = inject_txt.replace(" mediaanalysisd ", " ")
    torch_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured deferredmediad"
    old_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured"
    if torch_group in inject_txt:
        pass
    elif old_group in inject_txt:
        inject_txt = inject_txt.replace(old_group, torch_group, 1)
    else:
        inject_txt = f"{inject_txt} ; {torch_group}"
    t112_group = "/redwood/lib/libredwood26_t112.dylib SpringBoard"
    if t112_group not in inject_txt:
        inject_txt = f"{inject_txt} ; {t112_group}"
    t113_settings_group = "/redwood/lib/libredwood26_settings.dylib Preferences"
    if t113_settings_group not in inject_txt:
        inject_txt = f"{inject_txt} ; {t113_settings_group}"
    t114_sensors_group = "/redwood/lib/libredwood26_sensors.dylib backboardd SpringBoard"
    old_t114_sensors_group = "/redwood/lib/libredwood26_sensors.dylib backboardd"
    if t114_sensors_group in inject_txt:
        pass
    elif old_t114_sensors_group in inject_txt:
        inject_txt = inject_txt.replace(old_t114_sensors_group, t114_sensors_group, 1)
    else:
        inject_txt = f"{inject_txt} ; {t114_sensors_group}"
    t116_poster_group = (
        "/redwood/lib/libredwood26_poster.dylib SpringBoard PosterBoard CollectionsPoster "
        "GradientPosterExtension KaleidoscopePoster AegirPoster Unity2025Poster UnityPoster "
        "WeatherPoster PridePosterExtension MonogramPosterExtension MercuryPosterExtension "
        "EmojiPosterExtension ClockPosterExtension PhotosPosterProvider"
    )
    if t116_poster_group not in inject_txt:
        inject_txt = f"{inject_txt} ; {t116_poster_group}"
    inject_txt += "\n"
    inject_bytes = inject_txt.encode("utf-8")
    assert len(inject_bytes) < 2000, f"inject.conf too large: {len(inject_bytes)}"
    inject_path.write_text(inject_txt)
    print(f"inject.conf len={len(inject_bytes)} B (limit 2048 B)")

    global_prefs = {
        "AppleLanguages": ["zh-Hans-CN", "en-US"],
        "AppleLocale": "zh_CN",
        "AppleKeyboards": [
            "zh_Hans-Pinyin@sw=Pinyin-Simplified;hw=Automatic",
            "en_US@sw=QWERTY;hw=Automatic",
            "emoji@sw=Emoji",
        ],
        "AppleKeyboardsExpanded": 1,
        "ApplePasscodeKeyboards": [
            "zh_Hans-Pinyin@sw=Pinyin-Simplified;hw=Automatic",
            "en_US@sw=QWERTY;hw=Automatic",
        ],
    }
    gp_bytes = plistlib.dumps(global_prefs, fmt=plistlib.FMT_BINARY)
    va_dict = {
        "ProductIDOverride": 9,
        "AcousticIDFolder": "AID8021",
        "DisableOutputProcessing": True,
        "BuiltInMicSelection": 1,
    }
    va_prefs = plistlib.dumps(va_dict, fmt=plistlib.FMT_BINARY)
    for home in ("mobile", "root"):
        pdir = STAGE_T120 / f"var/{home}/Library/Preferences"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / ".GlobalPreferences.plist").write_bytes(gp_bytes)
        os.chmod(pdir / ".GlobalPreferences.plist", 0o644)
        (pdir / "com.apple.audio.virtualaudio.plist").write_bytes(va_prefs)
        os.chmod(pdir / "com.apple.audio.virtualaudio.plist", 0o644)

    # Step 22 (trial-114-v2): 23G90 bluetoothd DebugPrefs::getBool 7-section nested dict
    bt_dbg_plist = {
        "AE": {"DisableExtScans": True},
        "LE": {
            "AppleExtendedAdvertisingReport": False,
            "DisableADVBuffers": True,
            "DisableMatchBuffers": True,
        },
        "LowPowerCoreScan": {
            "DisableLEConnectionStatsV1": True,
            "DisableLowPowerCoreScan": True,
            "DisableLowPowerCoreScanWithLimitedRSSIReading": True,
        },
        "Scan": {
            "DisableMatchTableConfigV2": True,
            "DisableMatchTableConfigV3": True,
        },
        "ScanCore": {"EnableScanCore": False},
        "ScanEnhancements": {
            "DisableRemoveMultipleDupliateEntries": True,
            "DisableScanEnhancements": True,
            "KeepDupFilterWhenScanEnable": True,
        },
        "VSCScanParams": {"DisableVSCScanParams": True},
    }
    bt_dbg_path = STAGE_T120 / "var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist"
    bt_dbg_path.write_bytes(plistlib.dumps(bt_dbg_plist, fmt=plistlib.FMT_XML, sort_keys=True))
    os.chmod(bt_dbg_path, 0o600)

    kbd_pref_path = STAGE_T120 / "var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist"
    kbd_prefs = plistlib.loads(kbd_pref_path.read_bytes()) if kbd_pref_path.is_file() else {}
    kbd_prefs.update({
        "DidShowContinuousPathIntroduction": True,
        "KeyboardPrediction": True,
        "KeyboardShowPredictionBar": True,
    })
    kbd_pref_path.write_bytes(plistlib.dumps(kbd_prefs, fmt=plistlib.FMT_BINARY))
    os.chmod(kbd_pref_path, 0o644)

    var_skel_path = STAGE_T120 / "etc/var.skel"
    skel_text = var_skel_path.read_text(errors="replace")
    if not skel_text.endswith("\n"):
        skel_text += "\n"
    for ln in (
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/.GlobalPreferences.plist\t/var/mobile/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/.GlobalPreferences.plist\t/var/root/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist\t/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/com.apple.audio.virtualaudio.plist\t/var/root/Library/Preferences/com.apple.audio.virtualaudio.plist",
        "f\t600\t501\t501\t/private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist\t/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist",
    ):
        if ln not in skel_text:
            skel_text += ln + "\n"
    var_skel_path.write_text(skel_text)
    # Step 31B + Step 22: preset SystemConfiguration/preferences.plist (eliminates "(null)" device name)
    sc_dir = STAGE_T120 / "var/preferences/SystemConfiguration"
    sc_dir.mkdir(parents=True, exist_ok=True)
    sc_plist = {
        "System": {
            "Network": {"HostNames": {"LocalHostName": "iPhone"}},
            "System": {
                "ComputerName": "iPhone",
                "ComputerNameEncoding": 134217984,
                "HostName": "iPhone",
            },
        },
    }
    sc_path = sc_dir / "preferences.plist"
    sc_path.write_bytes(plistlib.dumps(sc_plist, fmt=plistlib.FMT_XML, sort_keys=True))
    os.chmod(sc_path, 0o644)
    skel_text = var_skel_path.read_text(errors="replace")
    if not skel_text.endswith("\n"):
        skel_text += "\n"
    for ln in (
        "d\t755\t0\t0\t/private/var/preferences/SystemConfiguration",
        "f\t644\t0\t0\t/private/var/preferences/SystemConfiguration/preferences.plist\t/var/preferences/SystemConfiguration/preferences.plist",
    ):
        if ln not in skel_text:
            skel_text += ln + "\n"
    var_skel_path.write_text(skel_text)
    assert var_skel_path.stat().st_size < 16000

    # Step 32: wire fat libredwood-tweaks.dylib, com.redwood.{jb,sshd}.plist, inject.conf & optional SSH pubkey
    jb_rd = stage_jb_into_ramdisk(
        STAGE_T120,
        tweaks_dylib=tweaks_dylib,
        authorized_keys=args.ssh_authorized_keys,
    )
    print(f"Step 32 /var/jb ramdisk wired: {jb_rd}")

    # Step 25 Stage 2B: wire locationd plist, libredwood26_location.dylib, var.skel & inject.conf
    loc_rd = stage_location_into_ramdisk(STAGE_T120, dylib_path=location_dylib)
    print(f"Step 25 Stage 2B location ramdisk wired: {loc_rd}")

    # Step 22 Track A (trial-118): stage stock Apple-signed BTAudioHALPlugin.driver alongside RedwoodAudio.driver in /hal
    btaudio_rd = stage_btaudio_into_ramdisk(STAGE_T120)
    print(f"Step 22 Track A BT Audio HAL ramdisk wired: {btaudio_rd}")
    inject_bytes = inject_path.read_bytes()
    assert len(inject_bytes) < 2000, f"final inject.conf too large: {len(inject_bytes)}"
    print(f"final inject.conf len={len(inject_bytes)} B (limit 2048 B)")

    for check_dir in (ld_dir, la_dir):
        for other in sorted(check_dir.glob("*.plist")):
            if other.name in ("com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
                continue
            od = plistlib.loads(other.read_bytes())
            if od.get("Disabled") is True:
                continue
            ms = od.get("MachServices")
            if isinstance(ms, dict):
                overlap = sink_services & set(ms.keys())
                assert not overlap, f"MachService collision with {check_dir.name}/{other.name}: {overlap}"

    missing_protected = [p for p in PROTECTED_LAUNCH_DAEMONS if not (ld_dir / p).is_file()]
    assert not missing_protected, f"protected LaunchDaemons missing: {missing_protected}"
    remaining_daemons = len(list(ld_dir.glob("*.plist")))
    remaining_angels = len(list(la_dir.glob("*.plist")))
    print(
        f"Trial-120 governance OK: pruned {pruned_count} daemons ({pruned_bytes} B), "
        f"siriactionsd ExitTimeOut=3 (pruned {len(sa_removed_activities)} xpc.activity), "
        f"bluetoothd+BlueTool wired, varstore ExitTimeOut=45 watch={args.var_watch_secs}s, rtcsync=watch30, "
        f"LaunchDaemons={remaining_daemons} LaunchAngels={remaining_angels}"
    )

    root_t120 = out_dir / "root-trial120.apfs"
    if root_t120.exists():
        root_t120.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t120),
        f"redwood={STAGE_T120}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t120),
        f"redwood={STAGE_T120}",
    ], check=True)

    now_epoch = int(time.time())
    audio_args = "dadaaudio=2"
    if args.sound_below is not None:
        audio_args += f" sound_below={args.sound_below}"
    extra_args = ""
    if args.periph_probe_arg is not None:
        extra_args += f" periph_probe={args.periph_probe_arg}"
    if args.fb_power_arg is not None:
        extra_args += f" fb_power={args.fb_power_arg}"
    if args.psci_poweroff_arg is not None:
        extra_args += f" psci_poweroff={args.psci_poweroff_arg}"

    t118_flags = ""
    if args.var_fs == "hfs":
        t118_flags += " var_fs=hfs"
    if args.dadamemlat == 1:
        t118_flags += " dadamemlat=1"

    # Trial-118a: +24 B (var_fs=hfs dadamemlat=1) -> 910 B (+96 = 1006 / 1024 B, strict < 1024 B)
    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 ufs_write=1 var_store=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        f"nx789jtouch=1 nx789jbuttons=1 torch=3 {audio_args} {prof['probe_args']}{extra_args} "
        "cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1"
        f"{t118_flags} "
        f"epoch={now_epoch} nxlog-id={prof['log_id']}"
    )
    assert len(cmdline) + 96 <= 1024, f"cmdline too long: {len(cmdline)} B (limit {1024 - 96})"
    if args.var_fs == "hfs":
        assert "var_fs=hfs" in cmdline
    if args.dadamemlat == 1:
        assert "dadamemlat=1" in cmdline
    if not extra_args and args.sound_below is None and args.var_fs == "hfs" and args.dadamemlat == 1:
        assert len(cmdline) == 910, f"unexpected cmdline length {len(cmdline)} (expected 910)"
    assert "ml_io_unmap=1" not in cmdline, "FORBIDDEN ml_io_unmap=1 in cmdline"
    assert "ufs_write=1" in cmdline
    assert "var_store=1" in cmdline
    assert "wifi=1" not in cmdline
    assert "gpio202" not in cmdline
    assert "torch=3" in cmdline
    assert "dadaaudio=2" in cmdline
    assert "dadamic=3" in cmdline
    print(f"PROFILE={args.profile} CMDLINE ({len(cmdline)} B, +96={len(cmdline) + 96}/1024): {cmdline}")

    golden_boot = next((p for p in GOLDEN_BOOT_CANDIDATES if p.is_file()), None)
    assert golden_boot is not None, f"missing golden boot.img in {GOLDEN_BOOT_CANDIDATES}"
    boot_out = out_dir / "boot.img"
    shutil.copy2(golden_boot, boot_out)
    assert sha256_file(boot_out) == "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

    payload_out = out_dir / "nx789j-stage2-dsu-payload.bin"
    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(payload_out),
        f"loader.efi={loader_bin}",
        f"kernel={kernel_bin}",
        f"ramdisk={root_t120}",
        "--cmdline", cmdline,
    ], check=True)
    payload_sz = payload_out.stat().st_size
    print(f"PAYLOAD_BYTES={payload_sz} (limit 95900000, headroom={95_900_000 - payload_sz} B)")
    assert payload_sz <= 95_900_000, f"payload too large: {payload_sz}"
    assert payload_sz <= pack_nx789j_bootimg.PAYLOAD_MAX - 0x1000

    vboot_out = out_dir / "vendor_boot.img"
    pack_nx789j_bootimg.pack_vendor_boot_img(payload_out, vboot_out)
    assert vboot_out.stat().st_size == 100_663_296
    (out_dir / "payload.json").write_text(json.dumps({"kernel_args": cmdline}, indent=2) + "\n")

    vparts = vendor_boot.parse(vboot_out.read_bytes())
    assert vparts["ramdisk"] == payload_out.read_bytes()
    entries = parse_xnup(vparts["ramdisk"])
    assert entries["loader.efi"][1] == sha256_file(loader_bin)
    assert entries["kernel"][1] == sha256_file(kernel_bin)
    assert entries["ramdisk"][1] == sha256_file(root_t120)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(kernel_bin)
    lsha = sha256_file(loader_bin)
    vs_sha = sha256_file(var_store_bin)
    rtc_sha = sha256_file(rtc_sync_bin)
    hotd_sha = sha256_file(hotd_bin)
    bt_sha = sha256_file(bluetool_bin)
    inj112_sha = sha256_file(inject_t112_dylib)
    settings_sha = sha256_file(settings_dylib)
    sensors_sha = sha256_file(sensors_dylib)
    tweaks_sha = sha256_file(tweaks_dylib)
    meta = {
        "trial": f"trial-120-{args.profile}",
        "var_fs_mode": args.var_fs,
        "dadamemlat_enabled": bool(args.dadamemlat),
        "btaudio_hal_enabled": True,
        "btaudio_hal_binary_sha256": btaudio_rd["binary_sha256"],
        "btaudio_hal_zlib_bytes": btaudio_rd["bundle_zlib_bytes"],
        "b1_anim_edr_enabled": True,
        "unixnu_hfs_var_gib": [14.0, 19.5],
        "profile": args.profile,
        "purpose": prof["purpose"],
        "seld_pruned": True,
        "abm_helper_pruned": True,
        "bluetoothd_enabled": True,
        "siriactionsd_enabled": True,
        "siriactionsd_exit_timeout": 3,
        "siriactionsd_pruned_xpc_activities": sa_removed_activities,
        "varstore_exit_timeout": 45,
        "rtcsync_exit_timeout": 5,
        "kernel_sha": ksha,
        "loader_sha": lsha,
        "init_t117_sha": sha256_file(init_bin),
        "var_store_t114_sha": vs_sha,
        "rtc_sync_t111_sha": rtc_sha,
        "hotd_t116_sha": hotd_sha,
        "pandora_sink_t116_sha": sha256_file(pandora_sink_bin),
        "poster_t116_sha": sha256_file(poster_dylib),
        "location_t117_sha": sha256_file(location_dylib),
        "locationd_enabled": True,
        "locationd_exit_timeout": 3,
        "gpsd_pruned": True,
        "bluetoothaudiod_enabled": True,
        "bluetoothaudiod_exit_timeout": 3,
        "bluetool_t114_sha": bt_sha,
        "inject26_t112_sha": inj112_sha,
        "settings_t113_sha": settings_sha,
        "sensors_t114_sha": sensors_sha,
        "tweaks_t114_sha": tweaks_sha,
        "metallib_migrated_to_system_zh": True,
        "jb_var_jb_enabled": True,
        "system_config_device_name": "iPhone",
        "driverkitd_pruned": True,
        "powerlog_helperd_pruned": True,
        "carkitd_pruned": True,
        "var_watch_secs": args.var_watch_secs,
        "unixnu_write_window_gib": [14.0, 19.5],
        "var_store_slots_gib": [],
        "system_full_gib": 7.720,
        "system_full_sha256": "815942081d8107892a2d002d15bb8e58cf1a2a7511465e78d9cff54c3aea0cd9",
        "torch_dylib_sha": sha256_file(torch_dylib),
        "camera_avtest_sha": sha256_file(CAMERA_AVTEST_BIN),
        "pruned_launch_daemons": pruned_count,
        "remaining_launch_daemons": remaining_daemons,
        "launch_angels_count": remaining_angels,
        "redwood_audio_sha": sha256_file(REDWOOD_AUDIO_BIN),
        "redwood_metal_sha": sha256_file(redwood_metal_bin),
        "turnip_t120_sha": sha256_file(turnip_bin),
        "gpu_g2_host_selective": True,
        "ramdisk_sha": sha256_file(root_t120),
        "payload_bytes": payload_sz,
        "payload_headroom_bytes": 95_900_000 - payload_sz,
        "cmdline_len": len(cmdline),
        "inject_conf_len": len(inject_bytes),
        "vboot_sha": vsha,
        "cmdline": cmdline,
    }
    meta_txt = json.dumps(meta, indent=2) + "\n"
    (out_dir / "manifest.json").write_text(meta_txt)
    (out_dir / f"manifest-{args.profile}.json").write_text(meta_txt)
    print(
        f"PACK_trial120_{args.profile}_OK kernel_sha={ksha} loader_sha={lsha} "
        f"var_store_sha={vs_sha} bluetool_sha={bt_sha} inject_t112_sha={inj112_sha} "
        f"vboot_sha={vsha} payload_bytes={payload_sz} cmdline_len={len(cmdline)}"
    )


if __name__ == "__main__":
    main()
