#!/usr/bin/env python3
"""Pack NX789J stage2 trial-105 for Camera Stage 4 (iOS 26 Camera.app live preview & still capture):
  --profile cam_live : Stage 4 default (cam=5, no cam_probe, OV50E40 3-trio C-PHY on-demand live streaming + MiniM2Scaler + V53 Path B1)
  --profile cam5     : Stage 3B-2 regression (cam_probe=5 OV50E40)
  --profile cam4     : Stage 3B-1 regression (cam_probe=4 OV02F10)
  --profile mpss4    : Baseband L3a regression (mpss_probe=4)

Preserves the full 3-way audio baseline (4-ch OBJECT_CODEC RedwoodAudio, 4-key VirtualAudio plist,
dadamic=3, torch=3, dadaaudio=2) and reclaims 1.16 MiB by omitting the debug-only
Metal.framework/MTLRaytracingRuntime_instrumented.rtlib (keeping the production .rtlib intact)
to fit the full 19-plist V53 CMCaptureResources overlay via standard read-only bindfs.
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
STAGE_T105 = BASE / "tmp_test/stage2_trial105_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
INIT_T105_BIN = BASE / "tmp_test/init_t105"
TORCH_DYLIB = BASE / "tmp_test/libredwood-torch26.dylib"
CAMERA_AVTEST_BIN = BASE / "tmp_test/camera_avtest_stage4"
V53_RESOURCES_DIR = BASE / "tmp_test/CMCaptureResources/V53"
CAM_PLIST = REPO_WIN / "userland/com.apple.cameracaptured.plist"
HAPTIC_RAM_BIN = PERIPH_DUMP / "haptic_ram.bin"
AW882XX_ACF_BIN = PERIPH_DUMP / "aw882xx_acf.bin"
INJECT26_T96 = BASE / "tmp_test/libredwood26_t96.dylib"
REDWOOD_AUDIO_BIN = BASE / "tmp_test/RedwoodAudio"
OUT_DIR = STAGE2 / "trial-105-input"

PROFILES = {
    "cam_live": {
        "probe_args": "cam=5 mpss_probe=1 dadamic=3",
        "log_id": "t105cl",
        "purpose": "Stage 4: Live Camera.app preview & still capture (OV50E40 3-trio C-PHY on-demand /dev/redwood-camera + MiniM2Scaler + V53 Path B1) + 3-way audio baseline",
    },
    "cam5": {
        "probe_args": "cam_probe=5 mpss_probe=1 dadamic=3",
        "log_id": "t105c5",
        "purpose": "Stage 3B-2 regression: OV50E40 3-trio C-PHY boot probe + 3-way audio baseline",
    },
    "cam4": {
        "probe_args": "cam_probe=4 mpss_probe=1 dadamic=3",
        "log_id": "t105c4",
        "purpose": "Stage 3B-1 regression: OV02F10 1-lane D-PHY boot probe + 3-way audio baseline",
    },
    "mpss4": {
        "probe_args": "cam_probe=1 mpss_probe=4 dadamic=3",
        "log_id": "t105m4",
        "purpose": "Baseband L3a regression + 3-way audio baseline",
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
    args = ap.parse_args()
    prof = PROFILES[args.profile]

    assert STAGE_T71.is_dir(), f"missing {STAGE_T71}"
    assert KERNEL.is_file(), f"missing {KERNEL}"
    assert LOADER.is_file(), f"missing {LOADER}"
    assert FONT_LOAD_BIN.is_file(), f"missing {FONT_LOAD_BIN}"
    assert INIT_T105_BIN.is_file(), f"missing {INIT_T105_BIN}"
    assert TORCH_DYLIB.is_file(), f"missing {TORCH_DYLIB}"
    assert CAMERA_AVTEST_BIN.is_file(), f"missing {CAMERA_AVTEST_BIN}"
    assert V53_RESOURCES_DIR.is_dir(), f"missing {V53_RESOURCES_DIR}"
    assert CAM_PLIST.is_file(), f"missing {CAM_PLIST}"
    assert HAPTIC_RAM_BIN.is_file(), f"missing {HAPTIC_RAM_BIN}"
    assert AW882XX_ACF_BIN.is_file(), f"missing {AW882XX_ACF_BIN}"
    assert INJECT26_T96.is_file(), f"missing {INJECT26_T96}"
    assert REDWOOD_AUDIO_BIN.is_file(), f"missing {REDWOOD_AUDIO_BIN}"

    v53_plists = sorted(V53_RESOURCES_DIR.glob("*.plist"))
    assert len(v53_plists) == 19, f"expected 19 V53 plists, got {len(v53_plists)}"

    hraw = HAPTIC_RAM_BIN.read_bytes()
    assert len(hraw) == 1049 and ((hraw[0] << 8) | hraw[1]) == (sum(hraw[2:]) & 0xFFFF) == 0xC08D
    araw = AW882XX_ACF_BIN.read_bytes()
    assert len(araw) == 2016 and araw[4:9] == b"A1901", f"unexpected aw882xx_acf.bin ({len(araw)} B)"

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if STAGE_T105.exists():
        shutil.rmtree(STAGE_T105)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T105)], check=True)

    shutil.copy2(HAPTIC_RAM_BIN, STAGE_T105 / "fw/haptic_ram.bin")
    os.chmod(STAGE_T105 / "fw/haptic_ram.bin", 0o644)
    shutil.copy2(AW882XX_ACF_BIN, STAGE_T105 / "fw/aw882xx_acf.bin")
    os.chmod(STAGE_T105 / "fw/aw882xx_acf.bin", 0o644)

    shutil.copy2(INJECT26_T96, STAGE_T105 / "lib/libredwood26.dylib")
    os.chmod(STAGE_T105 / "lib/libredwood26.dylib", 0o755)
    shutil.copy2(REDWOOD_AUDIO_BIN, STAGE_T105 / "lib/RedwoodAudio.driver/RedwoodAudio")
    os.chmod(STAGE_T105 / "lib/RedwoodAudio.driver/RedwoodAudio", 0o755)

    reclaimed = 0
    for dead_rel in UNUSED_LEGACY_DYLIBS:
        p = STAGE_T105 / dead_rel
        if p.is_file():
            reclaimed += p.stat().st_size
            p.unlink()
    tunings_dir = STAGE_T105 / "tunings"
    if tunings_dir.exists():
        shutil.rmtree(tunings_dir)

    # Approved lossless space reclaim (#280): remove debug-only instrumented Metal raytracing rtlib
    inst_rtlib = STAGE_T105 / METAL_INSTRUMENTED_RTLIB
    prod_rtlib = STAGE_T105 / METAL_PRODUCTION_RTLIB
    assert prod_rtlib.is_file(), f"missing production rtlib: {prod_rtlib}"
    if inst_rtlib.is_file():
        reclaimed += inst_rtlib.stat().st_size
        inst_rtlib.unlink()
    assert prod_rtlib.is_file() and not inst_rtlib.exists()
    print(f"Pruned unused legacy files + instrumented Metal rtlib ({reclaimed} B) + omitted redundant ramdisk tunings/AID8021")

    # Stage 4 userland artifacts: init, camera_avtest, libredwood-torch26.dylib, V53 CMCaptureResources
    shutil.copy2(INIT_T105_BIN, STAGE_T105 / "sbin/init")
    os.chmod(STAGE_T105 / "sbin/init", 0o755)
    shutil.copy2(CAMERA_AVTEST_BIN, STAGE_T105 / "bin/camera_avtest")
    os.chmod(STAGE_T105 / "bin/camera_avtest", 0o755)
    shutil.copy2(TORCH_DYLIB, STAGE_T105 / "lib/libredwood-torch26.dylib")
    os.chmod(STAGE_T105 / "lib/libredwood-torch26.dylib", 0o755)

    v53_dst = STAGE_T105 / "lib/CMCaptureResources/V53"
    if v53_dst.exists():
        shutil.rmtree(v53_dst)
    v53_dst.mkdir(parents=True, exist_ok=True)
    for pf in v53_plists:
        dst_pf = v53_dst / pf.name
        shutil.copy2(pf, dst_pf)
        os.chmod(dst_pf, 0o644)
    assert len(list(v53_dst.glob("*.plist"))) == 19

    shutil.copy2(FONT_LOAD_BIN, STAGE_T105 / "bin/font_load")
    os.chmod(STAGE_T105 / "bin/font_load", 0o755)
    (STAGE_T105 / "etc/rc").write_text(
        "# Run Turnip/RedwoodGPU smoke test, load persistent CJK fonts, and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T105 / "etc/rc", 0o755)

    cam_dst = STAGE_T105 / "LaunchDaemons/com.apple.cameracaptured.plist"
    shutil.copy2(CAM_PLIST, cam_dst)
    os.chmod(cam_dst, 0o644)

    inject_path = STAGE_T105 / "etc/inject.conf"
    inject_txt = inject_path.read_text(errors="replace").strip()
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
        pdir = STAGE_T105 / f"var/{home}/Library/Preferences"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / ".GlobalPreferences.plist").write_bytes(gp_bytes)
        os.chmod(pdir / ".GlobalPreferences.plist", 0o644)
        (pdir / "com.apple.audio.virtualaudio.plist").write_bytes(va_prefs)
        os.chmod(pdir / "com.apple.audio.virtualaudio.plist", 0o644)

    kbd_pref_path = STAGE_T105 / "var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist"
    kbd_prefs = plistlib.loads(kbd_pref_path.read_bytes()) if kbd_pref_path.is_file() else {}
    kbd_prefs.update({
        "DidShowContinuousPathIntroduction": True,
        "KeyboardPrediction": True,
        "KeyboardShowPredictionBar": True,
    })
    kbd_pref_path.write_bytes(plistlib.dumps(kbd_prefs, fmt=plistlib.FMT_BINARY))
    os.chmod(kbd_pref_path, 0o644)

    var_skel_path = STAGE_T105 / "etc/var.skel"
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

    root_t105 = OUT_DIR / "root-trial105.apfs"
    if root_t105.exists():
        root_t105.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t105),
        f"redwood={STAGE_T105}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t105),
        f"redwood={STAGE_T105}",
    ], check=True)

    now_epoch = int(time.time())
    audio_args = "dadaaudio=2"
    if args.sound_below is not None:
        audio_args += f" sound_below={args.sound_below}"

    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        f"nx789jtouch=1 nx789jbuttons=1 torch=3 {audio_args} {prof['probe_args']} "
        "cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadagpu_low=1 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} nxlog-id={prof['log_id']}"
    )
    assert len(cmdline) + 96 < 1024, f"cmdline too long: {len(cmdline)} B (limit {1024 - 96 - 1})"
    assert "wifi=1" not in cmdline, "forbidden wifi=1 in cmdline"
    assert "gpio202" not in cmdline, "forbidden gpio202 in cmdline"
    assert "torch=3" in cmdline, "torch=3 must remain for loader-nx789j.efi"
    assert "dadaaudio=2" in cmdline, "dadaaudio=2 must remain active"
    assert "dadamic=3" in cmdline, "dadamic=3 must remain active for 3-way audio"
    if args.profile == "cam_live":
        assert "cam=5" in cmdline, "cam=5 must be present for Stage 4 cam_live"
        assert "cam_probe=" not in cmdline, "cam_probe must be absent for Stage 4 cam_live"
    for dropped in ("touch_poll_us=", "dadagpu_keep=", "dadagpu_bin=", "dadagpu_hwcg=", "dadagpu_ifpc="):
        assert dropped not in cmdline, f"defaulted arg still in cmdline: {dropped}"
    print(f"PROFILE={args.profile} CMDLINE ({len(cmdline)} B, +96={len(cmdline) + 96}/1024): {cmdline}")

    boot_out = OUT_DIR / "boot.img"
    shutil.copy2(TRIAL15_BOOT, boot_out)
    assert sha256_file(boot_out) == "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

    payload_out = OUT_DIR / "nx789j-stage2-dsu-payload.bin"
    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(payload_out),
        f"loader.efi={LOADER}",
        f"kernel={KERNEL}",
        f"ramdisk={root_t105}",
        "--cmdline", cmdline,
    ], check=True)
    payload_sz = payload_out.stat().st_size
    print(f"PAYLOAD_BYTES={payload_sz} (limit 95900000, headroom={95_900_000 - payload_sz} B)")
    assert payload_sz <= 95_900_000, f"payload too large: {payload_sz}"
    assert payload_sz <= pack_nx789j_bootimg.PAYLOAD_MAX - 0x1000

    vboot_out = OUT_DIR / "vendor_boot.img"
    pack_nx789j_bootimg.pack_vendor_boot_img(payload_out, vboot_out)
    assert vboot_out.stat().st_size == 100_663_296
    (OUT_DIR / "payload.json").write_text(json.dumps({"kernel_args": cmdline}, indent=2) + "\n")

    vparts = vendor_boot.parse(vboot_out.read_bytes())
    assert vparts["ramdisk"] == payload_out.read_bytes()
    entries = parse_xnup(vparts["ramdisk"])
    assert entries["loader.efi"][1] == sha256_file(LOADER)
    assert entries["kernel"][1] == sha256_file(KERNEL)
    assert entries["ramdisk"][1] == sha256_file(root_t105)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    lsha = sha256_file(LOADER)
    meta = {
        "trial": f"trial-105-{args.profile}",
        "profile": args.profile,
        "purpose": prof["purpose"],
        "va_prefs": va_dict,
        "kernel_sha": ksha,
        "loader_sha": lsha,
        "init_t105_sha": sha256_file(INIT_T105_BIN),
        "torch_dylib_sha": sha256_file(TORCH_DYLIB),
        "camera_avtest_sha": sha256_file(CAMERA_AVTEST_BIN),
        "v53_plist_count": len(v53_plists),
        "redwood_audio_sha": sha256_file(REDWOOD_AUDIO_BIN),
        "aw882xx_acf_sha": sha256_file(AW882XX_ACF_BIN),
        "haptic_ram_sha": sha256_file(HAPTIC_RAM_BIN),
        "ramdisk_sha": sha256_file(root_t105),
        "payload_bytes": payload_sz,
        "cmdline_len": len(cmdline),
        "inject_conf_len": len(inject_bytes),
        "vboot_sha": vsha,
        "cmdline": cmdline,
    }
    meta_txt = json.dumps(meta, indent=2) + "\n"
    (OUT_DIR / "manifest.json").write_text(meta_txt)
    (OUT_DIR / f"manifest-{args.profile}.json").write_text(meta_txt)
    print(f"PACK_trial105_{args.profile}_OK kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_sz} cmdline_len={len(cmdline)}")


if __name__ == "__main__":
    main()
