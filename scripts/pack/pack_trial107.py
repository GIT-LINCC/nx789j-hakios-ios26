#!/usr/bin/env python3
"""Pack NX789J stage2 trial-107: Triple-locked unixnu [6 GiB, 19.5 GiB) A/B dual-slot /private/var
persistence (Batch 3) on top of the verified trial-106 120 Hz scheduling/governance baseline.

Profiles:
  --profile cam_live : Stage 4 live Camera.app + trial-106 governance + trial-107 /private/var persistence
  --profile cam5     : Stage 3B-2 regression (cam_probe=5 OV50E40)
  --profile cam4     : Stage 3B-1 regression (cam_probe=4 OV02F10)
  --profile mpss4    : Baseband L3a regression (mpss_probe=4)

Key trial-107 additions vs trial-106:
  - Uses triple-locked loader-nx789j.efi (LUN 0 unixnu GUID/LBA verified, WRITE(10) + SYNCHRONIZE CACHE(10)
    + readback CRC32 hard-locked to rel LBA [1572864, 5111808) = [6 GiB, 19.5 GiB), abs [117055232, 120594176)).
  - Uses hardened XNU redwood_ufs.c (window intersection lock + 45 s VAR_SAVE_MS) and reboot_kernel()
    clean shutdown hook (varstore-shutdown-t107.patch) calling redwood_var_save_on_return().
  - Installs NX789J-localized /redwood/bin/var_store (device=/dev/rufs_unixnu, 2 x 4 GiB A/B slots at
    [6 GiB, 14 GiB), bootok disabled, SKIP includes hakios_fonts/redwood-hot/redwood-lib-orig).
  - Configures com.redwood.varstore.plist with `/redwood/bin/var_store watch 600` (JetsamPriority=140,
    EnablePressuredExit=False).
  - Adds `ufs_write=1 var_store=1` to cmdline (886 B, +96 = 982/1024).
  - Preserves 100% of trial-106 v3 governance (verbatim V53.plist, 31 LaunchAngels split, 68 pruned,
    36 protected daemons + 8 protected angels, 5-service xpc-sink, zero commcenter).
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
TRIAL15_BOOT = STAGE2 / "trial-15-input/boot.img"
STAGE_T71 = BASE / "tmp_test/stage2_trial71_root"
STAGE_T107 = BASE / "tmp_test/stage2_trial107_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
INIT_T106_BIN = BASE / "tmp_test/init_t106"
VAR_STORE_T107_BIN = BASE / "tmp_test/var_store_t107"
TORCH_DYLIB = BASE / "tmp_test/libredwood-torch26.dylib"
CAMERA_AVTEST_BIN = BASE / "tmp_test/camera_avtest_stage4"
V53_RESOURCES_DIR = BASE / "tmp_test/CMCaptureResources/V53"
CAM_PLIST = REPO_WIN / "userland/com.apple.cameracaptured.plist"
XPC_SINK_PLIST = REPO_WIN / "userland/com.redwood.xpc-sink.plist"
ROOTFS_LAUNCH_ANGELS_DIR = REPO / "ios26pro/rootfs/System/Library/LaunchAngels"
V53_JETSAM_SRC = REPO / "ios26pro/rootfs/System/Library/LaunchDaemons/com.apple.jetsamproperties.V53.plist"
V53_JETSAM_EXPECTED_SHA256 = "274d4e315ee57f070aff875060041db107a6bbf69eb245f41011f19aff61a2d0"
V53_JETSAM_EXPECTED_BYTES = 123338
HAPTIC_RAM_BIN = PERIPH_DUMP / "haptic_ram.bin"
AW882XX_ACF_BIN = PERIPH_DUMP / "aw882xx_acf.bin"
INJECT26_T96 = BASE / "tmp_test/libredwood26_t96.dylib"
REDWOOD_AUDIO_BIN = BASE / "tmp_test/RedwoodAudio"
DEFAULT_OUT_DIR = STAGE2 / "trial-107-input"

PROFILES = {
    "cam_live": {
        "probe_args": "cam=5 mpss_probe=1 dadamic=3",
        "log_id": "t107cl",
        "purpose": "Trial-107: Triple-locked unixnu [6, 19.5 GiB) A/B /private/var persistence + trial-106 120Hz/Jetsam/governance + Stage 4 Camera & 3-way audio",
    },
    "cam5": {
        "probe_args": "cam_probe=5 mpss_probe=1 dadamic=3",
        "log_id": "t107c5",
        "purpose": "Stage 3B-2 regression (OV50E40) on trial-107 persistence + scheduling baseline",
    },
    "cam4": {
        "probe_args": "cam_probe=4 mpss_probe=1 dadamic=3",
        "log_id": "t107c4",
        "purpose": "Stage 3B-1 regression (OV02F10) on trial-107 persistence + scheduling baseline",
    },
    "mpss4": {
        "probe_args": "cam_probe=1 mpss_probe=4 dadamic=3",
        "log_id": "t107m4",
        "purpose": "Baseband L3a regression on trial-107 persistence + scheduling baseline",
    },
}

UNUSED_LEGACY_DYLIBS = (
    "lib/libredwood-app.dylib",
    "lib/libredwood-fairplay.dylib",
    "lib/libredwood-media.dylib",
    "lib/libredwood-sb.dylib",
    "lib/libredwood-store.dylib",
    "lib/libredwood-tweaks.dylib",
    "lib/libredwood.dylib",
    "share/pattern.bin",
    "bin/metal_drv_test",
    "bin/triangle_app",
    "bin/metal_stubdev",
)

METAL_INSTRUMENTED_RTLIB = "frameworks/Metal.framework/MTLRaytracingRuntime_instrumented.rtlib"
METAL_PRODUCTION_RTLIB = "frameworks/Metal.framework/MTLRaytracingRuntime.rtlib"

# 68 verified hardware-less background analysis / cloud / watch / telemetry / sync daemons.
# Preserves all Photos/Camera/Settings/Wi-Fi/Audio/Pinyin/UI/System core services
# (including nanoregistryd & nanoregistrylaunchd required by NanoRegistry.framework).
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
    "com.apple.siriactionsd.plist",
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
    "com.apple.bluetoothaudiod.plist",
    "com.apple.bluetoothuserd.plist",
    "com.apple.bluetoothuiservice.plist",
    "com.apple.cloudpaird.plist",
)

# Mandatory core services that MUST remain present in LaunchDaemons/.
PROTECTED_LAUNCH_DAEMONS = (
    "com.apple.SpringBoard.plist",
    "com.apple.backboardd.plist",
    "com.apple.runningboardd.plist",
    "com.apple.wifid.plist",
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
    "com.redwood.thermald.plist",
    "com.redwood.xpc-sink.plist",
)

# Mandatory core LaunchAngels that MUST live in /LaunchAngels (not /LaunchDaemons) so launchd matches V4.Angel.Override.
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
    "com.redwood.thermald.plist",
)

sys.path.insert(0, str(BASE))
sys.path.insert(0, "/mnt/h/UniXNU/scripts")
import pack_nx789j_bootimg  # noqa: E402
from unixnu import vendor_boot  # noqa: E402


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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
    ap.add_argument("--skip-kernel", action="store_true", help="Reuse existing compiled kernel in /root/hakios-nx789j/out/mach.development.bcm2837")
    ap.add_argument("--sound-below", type=int, default=None, help="Optional sound_below in eighths of a dB")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory (override for dry-run budget checks)")
    ap.add_argument("--loader-bin", type=Path, default=LOADER, help="Compiled UEFI loader-nx789j.efi path")
    ap.add_argument("--kernel-bin", type=Path, default=KERNEL, help="Compiled XNU kernel path")
    ap.add_argument("--init-bin", type=Path, default=INIT_T106_BIN, help="Compiled & signed init_t106 binary path")
    ap.add_argument("--var-store-bin", type=Path, default=VAR_STORE_T107_BIN, help="Compiled & signed var_store_t107 binary path")
    ap.add_argument("--var-watch-secs", type=int, default=600, help="Periodic var_store watch save interval in seconds (0 = shutdown-only)")
    args = ap.parse_args()
    prof = PROFILES[args.profile]
    out_dir = args.out_dir
    loader_bin = args.loader_bin
    kernel_bin = args.kernel_bin
    init_bin = args.init_bin
    var_store_bin = args.var_store_bin
    assert args.var_watch_secs >= 0, f"invalid --var-watch-secs: {args.var_watch_secs}"

    assert STAGE_T71.is_dir(), f"missing {STAGE_T71}"
    assert kernel_bin.is_file(), f"missing {kernel_bin}"
    assert loader_bin.is_file(), f"missing {loader_bin}"
    assert FONT_LOAD_BIN.is_file(), f"missing {FONT_LOAD_BIN}"
    assert init_bin.is_file(), f"missing {init_bin}"
    assert var_store_bin.is_file(), f"missing {var_store_bin}"
    assert TORCH_DYLIB.is_file(), f"missing {TORCH_DYLIB}"
    assert CAMERA_AVTEST_BIN.is_file(), f"missing {CAMERA_AVTEST_BIN}"
    assert V53_RESOURCES_DIR.is_dir(), f"missing {V53_RESOURCES_DIR}"
    assert ROOTFS_LAUNCH_ANGELS_DIR.is_dir(), f"missing {ROOTFS_LAUNCH_ANGELS_DIR}"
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
    if STAGE_T107.exists():
        shutil.rmtree(STAGE_T107)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T107)], check=True)

    shutil.copy2(HAPTIC_RAM_BIN, STAGE_T107 / "fw/haptic_ram.bin")
    os.chmod(STAGE_T107 / "fw/haptic_ram.bin", 0o644)
    shutil.copy2(AW882XX_ACF_BIN, STAGE_T107 / "fw/aw882xx_acf.bin")
    os.chmod(STAGE_T107 / "fw/aw882xx_acf.bin", 0o644)

    shutil.copy2(INJECT26_T96, STAGE_T107 / "lib/libredwood26.dylib")
    os.chmod(STAGE_T107 / "lib/libredwood26.dylib", 0o755)
    shutil.copy2(REDWOOD_AUDIO_BIN, STAGE_T107 / "lib/RedwoodAudio.driver/RedwoodAudio")
    os.chmod(STAGE_T107 / "lib/RedwoodAudio.driver/RedwoodAudio", 0o755)

    reclaimed = 0
    for dead_rel in UNUSED_LEGACY_DYLIBS:
        p = STAGE_T107 / dead_rel
        if p.is_file():
            reclaimed += p.stat().st_size
            p.unlink()
    tunings_dir = STAGE_T107 / "tunings"
    if tunings_dir.exists():
        shutil.rmtree(tunings_dir)

    # Approved lossless space reclaim (#280): remove debug-only instrumented Metal raytracing rtlib
    inst_rtlib = STAGE_T107 / METAL_INSTRUMENTED_RTLIB
    prod_rtlib = STAGE_T107 / METAL_PRODUCTION_RTLIB
    assert prod_rtlib.is_file(), f"missing production rtlib: {prod_rtlib}"
    if inst_rtlib.is_file():
        reclaimed += inst_rtlib.stat().st_size
        inst_rtlib.unlink()
    assert prod_rtlib.is_file() and not inst_rtlib.exists()

    # Stage 4 + Trial-106 + Trial-107 userland artifacts: init_t106, var_store_t107, camera_avtest, torch dylib, V53 CMCaptureResources
    shutil.copy2(init_bin, STAGE_T107 / "sbin/init")
    os.chmod(STAGE_T107 / "sbin/init", 0o755)
    shutil.copy2(var_store_bin, STAGE_T107 / "bin/var_store")
    os.chmod(STAGE_T107 / "bin/var_store", 0o755)
    shutil.copy2(CAMERA_AVTEST_BIN, STAGE_T107 / "bin/camera_avtest")
    os.chmod(STAGE_T107 / "bin/camera_avtest", 0o755)
    shutil.copy2(TORCH_DYLIB, STAGE_T107 / "lib/libredwood-torch26.dylib")
    os.chmod(STAGE_T107 / "lib/libredwood-torch26.dylib", 0o755)

    v53_dst = STAGE_T107 / "lib/CMCaptureResources/V53"
    if v53_dst.exists():
        shutil.rmtree(v53_dst)
    v53_dst.mkdir(parents=True, exist_ok=True)
    for pf in v53_plists:
        dst_pf = v53_dst / pf.name
        shutil.copy2(pf, dst_pf)
        os.chmod(dst_pf, 0o644)
    assert len(list(v53_dst.glob("*.plist"))) == 19

    shutil.copy2(FONT_LOAD_BIN, STAGE_T107 / "bin/font_load")
    os.chmod(STAGE_T107 / "bin/font_load", 0o755)
    (STAGE_T107 / "etc/rc").write_text(
        "# Run Turnip/RedwoodGPU smoke test, load persistent CJK fonts, and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T107 / "etc/rc", 0o755)

    ld_dir = STAGE_T107 / "LaunchDaemons"
    cam_dst = ld_dir / "com.apple.cameracaptured.plist"
    shutil.copy2(CAM_PLIST, cam_dst)
    os.chmod(cam_dst, 0o644)

    # --- Batch 2A: Raw verbatim copy of stock com.apple.jetsamproperties.V53.plist (NEVER plistlib!) ---
    v53_jetsam_dst = ld_dir / "com.apple.jetsamproperties.V53.plist"
    shutil.copy2(V53_JETSAM_SRC, v53_jetsam_dst)
    os.chmod(v53_jetsam_dst, 0o644)
    v53_jetsam_sha = sha256_file(v53_jetsam_dst)
    assert v53_jetsam_dst.stat().st_size == V53_JETSAM_EXPECTED_BYTES, f"V53 jetsam size mismatch: {v53_jetsam_dst.stat().st_size}"
    assert v53_jetsam_sha == V53_JETSAM_EXPECTED_SHA256, f"V53 jetsam sha256 mismatch: {v53_jetsam_sha}"
    assert v53_jetsam_dst.read_bytes() == V53_JETSAM_SRC.read_bytes(), "V53 jetsam copy not byte-identical!"

    # --- Batch 2B + Batch 3: Protect Redwood system daemons & configure var_store watcher ---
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
        rp.write_bytes(plistlib.dumps(rd, fmt=plistlib.FMT_XML, sort_keys=True))
        os.chmod(rp, 0o644)

    # Verify com.redwood.varstore.plist final contents
    vs_plist = plistlib.loads((ld_dir / "com.redwood.varstore.plist").read_bytes())
    expected_vs_prog = ["/redwood/bin/var_store", "watch"] + ([str(args.var_watch_secs)] if args.var_watch_secs > 0 else [])
    assert vs_plist["ProgramArguments"] == expected_vs_prog, f"unexpected varstore ProgramArguments: {vs_plist['ProgramArguments']}"
    assert vs_plist["RunAtLoad"] is True
    assert vs_plist["EnablePressuredExit"] is False
    assert vs_plist["JetsamProperties"]["JetsamPriority"] == 140

    # --- Batch 2C: Prune hardware-less background analysis / cloud / watch / telemetry daemons ---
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

    # --- Batch 2C-bis: Split stock LaunchAngels out of LaunchDaemons into /LaunchAngels ---
    la_dir = STAGE_T107 / "LaunchAngels"
    if la_dir.exists():
        shutil.rmtree(la_dir)
    la_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(la_dir, 0o755)
    rootfs_angel_names = sorted(p.name for p in ROOTFS_LAUNCH_ANGELS_DIR.glob("*.plist"))
    assert len(rootfs_angel_names) >= 31, f"unexpected rootfs LaunchAngels count: {len(rootfs_angel_names)}"
    moved_angels = []
    for aname in rootfs_angel_names:
        src_p = ld_dir / aname
        if src_p.is_file():
            dst_p = la_dir / aname
            shutil.move(str(src_p), str(dst_p))
            os.chmod(dst_p, 0o644)
            moved_angels.append(aname)
    assert len(moved_angels) == 31, f"expected to move 31 LaunchAngels out of LaunchDaemons, moved {len(moved_angels)}"
    missing_angels = [p for p in PROTECTED_LAUNCH_ANGELS if not (la_dir / p).is_file()]
    assert not missing_angels, f"protected LaunchAngels missing in /LaunchAngels: {missing_angels}"
    leaked_angels = [p for p in moved_angels if (ld_dir / p).exists()]
    assert not leaked_angels, f"LaunchAngels still duplicated in /LaunchDaemons: {leaked_angels}"

    # --- Batch 2D: Install on-demand pandora_sink plist for dead BT/WiFiAnalytics/backupd XPC services ---
    assert (STAGE_T107 / "bin/pandora_sink").is_file(), "missing /redwood/bin/pandora_sink in stage root"
    sink_raw = XPC_SINK_PLIST.read_bytes()
    assert b"commcenter" not in sink_raw.lower(), "FORBIDDEN commcenter found in com.redwood.xpc-sink.plist!"
    sink_dst = ld_dir / "com.redwood.xpc-sink.plist"
    shutil.copy2(XPC_SINK_PLIST, sink_dst)
    os.chmod(sink_dst, 0o644)
    sink_dict = plistlib.loads(sink_raw)
    sink_services = set((sink_dict.get("MachServices") or {}).keys())
    expected_sink_services = {
        "com.apple.bluetooth.xpc",
        "com.apple.BTAudioHALPlugin.xpc",
        "com.apple.wifianalyticsd",
        "com.apple.wifianalyticsd.devicestore",
        "com.apple.backupd",
    }
    assert sink_services == expected_sink_services, f"unexpected xpc-sink MachServices: {sink_services}"
    assert sink_dict.get("RunAtLoad") is False, "com.redwood.xpc-sink.plist must be on-demand (RunAtLoad=False)"

    # Verify ZERO MachService collision with remaining LaunchDaemons & LaunchAngels
    for check_dir in (ld_dir, la_dir):
        for other in sorted(check_dir.glob("*.plist")):
            if other.name in ("com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
                continue
            od = plistlib.loads(other.read_bytes())
            ms = od.get("MachServices")
            if isinstance(ms, dict):
                overlap = sink_services & set(ms.keys())
                assert not overlap, f"MachService collision between xpc-sink and {check_dir.name}/{other.name}: {overlap}"

    missing_protected = [p for p in PROTECTED_LAUNCH_DAEMONS if not (ld_dir / p).is_file()]
    assert not missing_protected, f"protected LaunchDaemons missing: {missing_protected}"
    remaining_daemons = len(list(ld_dir.glob("*.plist")))
    remaining_angels = len(list(la_dir.glob("*.plist")))
    print(
        f"Trial-107 governance + persistence OK: V53 jetsam verbatim ({V53_JETSAM_EXPECTED_BYTES} B, sha={v53_jetsam_sha[:12]}), "
        f"pruned {pruned_count} daemons ({pruned_bytes} B), split {remaining_angels} LaunchAngels, "
        f"installed xpc-sink ({len(sink_services)} services), varstore watch={args.var_watch_secs}s, "
        f"total LaunchDaemons={remaining_daemons} LaunchAngels={remaining_angels}"
    )

    inject_path = STAGE_T107 / "etc/inject.conf"
    inject_txt = inject_path.read_text(errors="replace").strip()
    inject_txt = inject_txt.replace(" mediaanalysisd ", " ")
    torch_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured deferredmediad"
    old_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured"
    if torch_group in inject_txt:
        inject_txt += "\n"
    elif old_group in inject_txt:
        inject_txt = inject_txt.replace(old_group, torch_group, 1) + "\n"
    else:
        inject_txt = f"{inject_txt} ; {torch_group}\n"
    inject_bytes = inject_txt.encode("utf-8")
    assert len(inject_bytes) < 2000, f"inject.conf too long: {len(inject_bytes)} B"
    inject_path.write_text(inject_txt)
    print(f"inject.conf updated ({len(inject_bytes)} B): includes '{torch_group}'")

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
        pdir = STAGE_T107 / f"var/{home}/Library/Preferences"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / ".GlobalPreferences.plist").write_bytes(gp_bytes)
        os.chmod(pdir / ".GlobalPreferences.plist", 0o644)
        (pdir / "com.apple.audio.virtualaudio.plist").write_bytes(va_prefs)
        os.chmod(pdir / "com.apple.audio.virtualaudio.plist", 0o644)

    kbd_pref_path = STAGE_T107 / "var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist"
    kbd_prefs = plistlib.loads(kbd_pref_path.read_bytes()) if kbd_pref_path.is_file() else {}
    kbd_prefs.update({
        "DidShowContinuousPathIntroduction": True,
        "KeyboardPrediction": True,
        "KeyboardShowPredictionBar": True,
    })
    kbd_pref_path.write_bytes(plistlib.dumps(kbd_prefs, fmt=plistlib.FMT_BINARY))
    os.chmod(kbd_pref_path, 0o644)

    var_skel_path = STAGE_T107 / "etc/var.skel"
    skel_text = var_skel_path.read_text(errors="replace")
    if not skel_text.endswith("\n"):
        skel_text += "\n"
    for ln in (
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/.GlobalPreferences.plist\t/var/mobile/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/.GlobalPreferences.plist\t/var/root/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist\t/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/com.apple.audio.virtualaudio.plist\t/var/root/Library/Preferences/com.apple.audio.virtualaudio.plist",
    ):
        if ln not in skel_text:
            skel_text += ln + "\n"
    var_skel_path.write_text(skel_text)
    assert var_skel_path.stat().st_size < 16000

    root_t107 = out_dir / "root-trial107.apfs"
    if root_t107.exists():
        root_t107.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t107),
        f"redwood={STAGE_T107}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t107),
        f"redwood={STAGE_T107}",
    ], check=True)

    now_epoch = int(time.time())
    audio_args = "dadaaudio=2"
    if args.sound_below is not None:
        audio_args += f" sound_below={args.sound_below}"

    # Batch 3 persistence: enable triple-locked unixnu [6 GiB, 19.5 GiB) write window + /private/var A/B var_store
    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 ufs_write=1 var_store=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        f"nx789jtouch=1 nx789jbuttons=1 torch=3 {audio_args} {prof['probe_args']} "
        "cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} nxlog-id={prof['log_id']}"
    )
    assert len(cmdline) + 96 < 1024, f"cmdline too long: {len(cmdline)} B (limit {1024 - 96 - 1})"
    assert "ufs_write=1" in cmdline, "ufs_write=1 must be present for trial-107 persistence"
    assert "var_store=1" in cmdline, "var_store=1 must be present for trial-107 persistence"
    assert "wifi=1" not in cmdline, "forbidden wifi=1 in cmdline"
    assert "gpio202" not in cmdline, "forbidden gpio202 in cmdline"
    assert "torch=3" in cmdline, "torch=3 must remain for loader-nx789j.efi"
    assert "dadaaudio=2" in cmdline, "dadaaudio=2 must remain active"
    assert "dadamic=3" in cmdline, "dadamic=3 must remain active for 3-way audio"
    if args.profile == "cam_live":
        assert "cam=5" in cmdline, "cam=5 must be present for Stage 4 cam_live"
        assert "cam_probe=" not in cmdline, "cam_probe must be absent for Stage 4 cam_live"
    for dropped in ("touch_poll_us=", "dadagpu_keep=", "dadagpu_bin=", "dadagpu_hwcg=", "dadagpu_ifpc=", "dadagpu_low="):
        assert dropped not in cmdline, f"defaulted arg still in cmdline: {dropped}"
    print(f"PROFILE={args.profile} CMDLINE ({len(cmdline)} B, +96={len(cmdline) + 96}/1024): {cmdline}")

    boot_out = out_dir / "boot.img"
    shutil.copy2(TRIAL15_BOOT, boot_out)
    assert sha256_file(boot_out) == "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

    payload_out = out_dir / "nx789j-stage2-dsu-payload.bin"
    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(payload_out),
        f"loader.efi={loader_bin}",
        f"kernel={kernel_bin}",
        f"ramdisk={root_t107}",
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
    assert entries["ramdisk"][1] == sha256_file(root_t107)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(kernel_bin)
    lsha = sha256_file(loader_bin)
    vs_sha = sha256_file(var_store_bin)
    meta = {
        "trial": f"trial-107-{args.profile}",
        "profile": args.profile,
        "purpose": prof["purpose"],
        "va_prefs": va_dict,
        "kernel_sha": ksha,
        "loader_sha": lsha,
        "init_t106_sha": sha256_file(init_bin),
        "var_store_t107_sha": vs_sha,
        "var_watch_secs": args.var_watch_secs,
        "unixnu_write_window_gib": [6.0, 19.5],
        "var_store_slots_gib": [[6.0, 10.0], [10.0, 14.0]],
        "torch_dylib_sha": sha256_file(TORCH_DYLIB),
        "camera_avtest_sha": sha256_file(CAMERA_AVTEST_BIN),
        "v53_plist_count": len(v53_plists),
        "v53_jetsam_sha": v53_jetsam_sha,
        "v53_jetsam_bytes": V53_JETSAM_EXPECTED_BYTES,
        "pruned_launch_daemons": pruned_count,
        "remaining_launch_daemons": remaining_daemons,
        "launch_angels_count": remaining_angels,
        "xpc_sink_services": sorted(sink_services),
        "redwood_audio_sha": sha256_file(REDWOOD_AUDIO_BIN),
        "aw882xx_acf_sha": sha256_file(AW882XX_ACF_BIN),
        "haptic_ram_sha": sha256_file(HAPTIC_RAM_BIN),
        "ramdisk_sha": sha256_file(root_t107),
        "payload_bytes": payload_sz,
        "cmdline_len": len(cmdline),
        "inject_conf_len": len(inject_bytes),
        "vboot_sha": vsha,
        "cmdline": cmdline,
    }
    meta_txt = json.dumps(meta, indent=2) + "\n"
    (out_dir / "manifest.json").write_text(meta_txt)
    (out_dir / f"manifest-{args.profile}.json").write_text(meta_txt)
    print(f"PACK_trial107_{args.profile}_OK kernel_sha={ksha} loader_sha={lsha} var_store_sha={vs_sha} vboot_sha={vsha} payload_bytes={payload_sz} cmdline_len={len(cmdline)}")


if __name__ == "__main__":
    main()
