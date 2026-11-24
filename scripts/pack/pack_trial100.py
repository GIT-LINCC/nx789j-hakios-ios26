#!/usr/bin/env python3
"""Pack NX789J stage2 trial-100:
- Cmdline reclamation (-81 B): removes 5 now-defaulted pure-kernel args
  (touch_poll_us=2000, dadagpu_keep=1, dadagpu_bin=0xe8, dadagpu_hwcg=1, dadagpu_ifpc=1)
  while preserving boot-arg overrides and retaining torch=3 (required by loader-nx789j.efi).
- Adds strict read-only 3-way probes: cam_probe=1 (40s delay), mpss_probe=1 (45s delay),
  dadamic=4 (post-feeder WCD9395 read-only probe) alongside full dual AW88261 playback (dadaaudio=2).
- Preserves full trial-97/96/95/94/93 stack (dual AW88261 SmartPA + AudioReach + AW86927 haptics +
  PM8550 torch + backlight + zh-Hans UI/Pinyin + CJK fonts + RedwoodMetal + Wi-Fi + Dual-CDC/hotd).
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
STAGE_T100 = BASE / "tmp_test/stage2_trial100_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
TORCH_DYLIB = BASE / "tmp_test/libredwood-torch26.dylib"
CAM_PLIST = REPO_WIN / "userland/com.apple.cameracaptured.plist"
HAPTIC_RAM_BIN = PERIPH_DUMP / "haptic_ram.bin"
AW882XX_ACF_BIN = PERIPH_DUMP / "aw882xx_acf.bin"
AID8021_SRC = STAGE2 / "trial-96/AID8021"
INJECT26_T96 = BASE / "tmp_test/libredwood26_t96.dylib"
REDWOOD_AUDIO_BIN = BASE / "tmp_test/RedwoodAudio"
OUT_DIR = STAGE2 / "trial-100-input"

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

CLEAN_SPEAKER_DSPG = b"""graphName speaker_general

; I/O
in in
in inTelemetry
out out

; Boxes
box NFP nfnp 1 1 ; Non Finite Protection
box AUVolume (aufx voli appl) 1 1
box TelDead dead 1 0

; Formats
format inputFormat (48000 2)
format outputFormat (48000 2)
format telFormat (48000 4)

; Wires
wire (in 0) (NFP 0) inputFormat
wire (NFP 0) (AUVolume 0) outputFormat
wire (AUVolume 0) (out 0) outputFormat
wire (inTelemetry 0) (TelDead 0) telFormat

; Parameters
param vugd 0
wireGraphParam vugd (AUVolume 1601402742 0 0)
"""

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
    ap.add_argument("--mode", choices=("live", "probe"), default="live")
    ap.add_argument("--sound-below", type=int, default=None, help="Optional sound_below in eighths of a dB")
    args = ap.parse_args()

    assert STAGE_T71.is_dir(), f"missing {STAGE_T71}"
    assert KERNEL.is_file(), f"missing {KERNEL}"
    assert LOADER.is_file(), f"missing {LOADER}"
    assert FONT_LOAD_BIN.is_file(), f"missing {FONT_LOAD_BIN}"
    assert TORCH_DYLIB.is_file(), f"missing {TORCH_DYLIB}"
    assert CAM_PLIST.is_file(), f"missing {CAM_PLIST}"
    assert HAPTIC_RAM_BIN.is_file(), f"missing {HAPTIC_RAM_BIN}"
    assert AW882XX_ACF_BIN.is_file(), f"missing {AW882XX_ACF_BIN}"
    assert AID8021_SRC.is_dir(), f"missing {AID8021_SRC}"
    assert INJECT26_T96.is_file(), f"missing {INJECT26_T96}"
    assert REDWOOD_AUDIO_BIN.is_file(), f"missing {REDWOOD_AUDIO_BIN}"

    # Verify genuine NX789J haptic_ram.bin & aw882xx_acf.bin before packing
    hraw = HAPTIC_RAM_BIN.read_bytes()
    assert len(hraw) == 1049 and ((hraw[0] << 8) | hraw[1]) == (sum(hraw[2:]) & 0xFFFF) == 0xC08D
    araw = AW882XX_ACF_BIN.read_bytes()
    assert len(araw) == 2016 and araw[4:9] == b"A1901", f"unexpected aw882xx_acf.bin ({len(araw)} B)"

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if STAGE_T100.exists():
        shutil.rmtree(STAGE_T100)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T100)], check=True)

    # Install genuine NX789J haptic_ram.bin & aw882xx_acf.bin into fw/ (--plain fw)
    shutil.copy2(HAPTIC_RAM_BIN, STAGE_T100 / "fw/haptic_ram.bin")
    os.chmod(STAGE_T100 / "fw/haptic_ram.bin", 0o644)
    shutil.copy2(AW882XX_ACF_BIN, STAGE_T100 / "fw/aw882xx_acf.bin")
    os.chmod(STAGE_T100 / "fw/aw882xx_acf.bin", 0o644)

    # Install libredwood26.dylib (native SpringBoard haptics enabled) & updated RedwoodAudio.driver
    shutil.copy2(INJECT26_T96, STAGE_T100 / "lib/libredwood26.dylib")
    os.chmod(STAGE_T100 / "lib/libredwood26.dylib", 0o755)
    shutil.copy2(REDWOOD_AUDIO_BIN, STAGE_T100 / "lib/RedwoodAudio.driver/RedwoodAudio")
    os.chmod(STAGE_T100 / "lib/RedwoodAudio.driver/RedwoodAudio", 0o755)

    reclaimed = 0
    for dead_rel in UNUSED_LEGACY_DYLIBS:
        p = STAGE_T100 / dead_rel
        if p.is_file():
            reclaimed += p.stat().st_size
            p.unlink()
    print(f"Pruned {len(UNUSED_LEGACY_DYLIBS)} unused legacy files ({reclaimed} B)")

    # Install AID8021 tunings (genuine actuator_general + dual-bus speaker_general)
    aid_dst = STAGE_T100 / "tunings/AID8021"
    if aid_dst.exists():
        shutil.rmtree(aid_dst)
    shutil.copytree(AID8021_SRC, aid_dst)
    empty_pl = plistlib.dumps({}, fmt=plistlib.FMT_BINARY)
    meas_pl = plistlib.loads((AID8021_SRC / "VAD/speaker_measurement.austrip").read_bytes())
    auvol_effects = [
        e for s in meas_pl.get("strips", []) for e in s.get("effects", [])
        if e.get("displayname") == "AUVolume"
    ]
    assert len(auvol_effects) == 1, f"expected 1 AUVolume effect in speaker_measurement.austrip, got {len(auvol_effects)}"
    speaker_austrip_pl = plistlib.dumps({"strips": [{"effects": auvol_effects}]}, fmt=plistlib.FMT_BINARY)
    speaker_propstrip_pl = plistlib.dumps({"Boxes": []}, fmt=plistlib.FMT_BINARY)

    for p in aid_dst.rglob("*.austrip"):
        if p.name != "actuator_general.austrip":
            p.write_bytes(empty_pl)
    vad_dst = aid_dst / "VAD"
    for gname in ("speaker_general", "speaker_general_bottom", "speaker_raw", "speaker_measurement"):
        (vad_dst / f"{gname}.dspg").write_bytes(CLEAN_SPEAKER_DSPG)
    for name in (
        "speaker_general", "speaker_ringtone", "speaker_alarm", "speaker_movie",
        "speaker_siri", "speaker_echo_cancellation", "speaker_raw", "speaker_measurement",
    ):
        (vad_dst / f"{name}.austrip").write_bytes(speaker_austrip_pl)
        (vad_dst / f"{name}.propstrip").write_bytes(speaker_propstrip_pl)
    gc_path = vad_dst / "graph_configurations.plist"
    gc_pl = plistlib.loads(gc_path.read_bytes())
    gc_pl["CommonData"]["tuningPath"] = "/redwood/tunings/AID8021/VAD"
    gc_pl["CommonData"]["presetPath"] = "/redwood/tunings/AID8021/AU"
    for k, v in gc_pl.get("Configurations", {}).items():
        if v.get("chainType") == "clhs":
            v["chainType"] = "dflt"
            v["graph"] = "speaker_general"
            v["austrip"] = "speaker_general"
            v["propstrip"] = "speaker_general"
            v["volumeCommands"] = ["vugd"]
            v.pop("properties", None)
    gc_path.write_bytes(plistlib.dumps(gc_pl, fmt=plistlib.FMT_BINARY))
    for root_d, _, files_d in os.walk(STAGE_T100 / "tunings"):
        os.chmod(root_d, 0o755)
        for fn in files_d:
            os.chmod(os.path.join(root_d, fn), 0o644)

    shutil.copy2(FONT_LOAD_BIN, STAGE_T100 / "bin/font_load")
    os.chmod(STAGE_T100 / "bin/font_load", 0o755)
    (STAGE_T100 / "etc/rc").write_text(
        "# Run Turnip/RedwoodGPU smoke test, load persistent CJK fonts, and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T100 / "etc/rc", 0o755)

    # Preserve trial-95 iOS 26 cameracaptured torch bridge
    shutil.copy2(TORCH_DYLIB, STAGE_T100 / "lib/libredwood-torch26.dylib")
    os.chmod(STAGE_T100 / "lib/libredwood-torch26.dylib", 0o755)
    cam_dst = STAGE_T100 / "LaunchDaemons/com.apple.cameracaptured.plist"
    shutil.copy2(CAM_PLIST, cam_dst)
    os.chmod(cam_dst, 0o644)

    inject_path = STAGE_T100 / "etc/inject.conf"
    inject_txt = inject_path.read_text(errors="replace").strip()
    torch_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured"
    if torch_group not in inject_txt:
        inject_txt = f"{inject_txt} ; {torch_group}\n"
    else:
        inject_txt += "\n"
    assert len(inject_txt.encode("utf-8")) < 1000
    inject_path.write_text(inject_txt)

    # Simplified Chinese + Pinyin + VirtualAudio dual-route prefs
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
    va_prefs = plistlib.dumps({
        "ProductIDOverride": 9,
        "AcousticIDFolder": "../../../redwood/tunings/AID8021",
        "DisableOutputProcessing": True,
    }, fmt=plistlib.FMT_BINARY)
    for home in ("mobile", "root"):
        pdir = STAGE_T100 / f"var/{home}/Library/Preferences"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / ".GlobalPreferences.plist").write_bytes(gp_bytes)
        os.chmod(pdir / ".GlobalPreferences.plist", 0o644)
        (pdir / "com.apple.audio.virtualaudio.plist").write_bytes(va_prefs)
        os.chmod(pdir / "com.apple.audio.virtualaudio.plist", 0o644)

    kbd_pref_path = STAGE_T100 / "var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist"
    kbd_prefs = plistlib.loads(kbd_pref_path.read_bytes()) if kbd_pref_path.is_file() else {}
    kbd_prefs.update({
        "DidShowContinuousPathIntroduction": True,
        "KeyboardPrediction": True,
        "KeyboardShowPredictionBar": True,
    })
    kbd_pref_path.write_bytes(plistlib.dumps(kbd_prefs, fmt=plistlib.FMT_BINARY))
    os.chmod(kbd_pref_path, 0o644)

    var_skel_path = STAGE_T100 / "etc/var.skel"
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

    root_t100 = OUT_DIR / "root-trial100.apfs"
    if root_t100.exists():
        root_t100.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t100),
        f"redwood={STAGE_T100}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t100),
        f"redwood={STAGE_T100}",
    ], check=True)

    now_epoch = int(time.time())
    if args.mode == "probe":
        audio_args = "dadaaudio=1"
        log_id = "t100p"
    else:
        audio_args = "dadaaudio=2"
        if args.sound_below is not None:
            audio_args += f" sound_below={args.sound_below}"
        log_id = "t100"

    # Note:
    # - torch=3 MUST remain in cmdline because loader-nx789j.efi checks it to add MobileGestalt camera-flash.
    # - Removed 5 now-defaulted pure-kernel args (-81 B): touch_poll_us=2000, dadagpu_keep=1,
    #   dadagpu_bin=0xe8, dadagpu_hwcg=1, dadagpu_ifpc=1.
    # - Added 3 strictly read-only probes (+35 B): cam_probe=1 mpss_probe=1 dadamic=4.
    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        f"nx789jtouch=1 nx789jbuttons=1 torch=3 {audio_args} cam_probe=1 mpss_probe=1 dadamic=4 "
        "cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadagpu_low=1 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} nxlog-id={log_id}"
    )
    assert len(cmdline) + 96 < 1024, f"cmdline too long: {len(cmdline)} B (limit {1024 - 96 - 1})"
    assert "wifi=1" not in cmdline, "forbidden wifi=1 in cmdline"
    assert "torch=3" in cmdline, "torch=3 must remain for loader-nx789j.efi"
    assert "cam_probe=1" in cmdline and "mpss_probe=1" in cmdline and "dadamic=4" in cmdline
    if args.mode == "live":
        assert "dadaaudio=2" in cmdline and "nxlog-id=t100" in cmdline
    for dropped in ("touch_poll_us=", "dadagpu_keep=", "dadagpu_bin=", "dadagpu_hwcg=", "dadagpu_ifpc="):
        assert dropped not in cmdline, f"defaulted arg still in cmdline: {dropped}"
    print(f"MODE={args.mode} CMDLINE ({len(cmdline)} B, +96={len(cmdline) + 96}/1024): {cmdline}")

    boot_out = OUT_DIR / "boot.img"
    shutil.copy2(TRIAL15_BOOT, boot_out)
    assert sha256_file(boot_out) == "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

    payload_out = OUT_DIR / "nx789j-stage2-dsu-payload.bin"
    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(payload_out),
        f"loader.efi={LOADER}",
        f"kernel={KERNEL}",
        f"ramdisk={root_t100}",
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
    assert entries["ramdisk"][1] == sha256_file(root_t100)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    lsha = sha256_file(LOADER)
    meta = {
        "trial": f"trial-100-{args.mode}",
        "mode": args.mode,
        "purpose": "SM8750 cmdline -81B reclamation + 3-way read-only probes (cam_probe=1, mpss_probe=1, dadamic=4) + dual AW88261 AudioReach",
        "kernel_sha": ksha,
        "loader_sha": lsha,
        "aw882xx_acf_sha": sha256_file(AW882XX_ACF_BIN),
        "haptic_ram_sha": sha256_file(HAPTIC_RAM_BIN),
        "ramdisk_sha": sha256_file(root_t100),
        "payload_bytes": payload_sz,
        "cmdline_len": len(cmdline),
        "vboot_sha": vsha,
        "cmdline": cmdline,
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"PACK_trial100_{args.mode}_OK kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_sz} cmdline_len={len(cmdline)}")


if __name__ == "__main__":
    main()
