#!/usr/bin/env python3
"""Pack NX789J stage2 trial-96:
- Linear Haptic Motor (Awinic AW86927, chip ID 0x9270 @ I2C 0x5a on qupv3_hub_i2c4):
  * bsd/dev/redwood_haptic.c: SM8750 NX789J support (TLMM 0x102000, GPIO72 SDA / GPIO73 SCL
    with qcom,i2c_pull bit 13, GPIO178 RST, GPIO177 INT), genuine NX789J factory registers
    (vmax=0x48, gain=0x80, trim_lra=0x00, f0=167.2 Hz), genuine fw/haptic_ram.bin (1049 B,
    4 waveforms: tap=1, single-cycle 170 Hz loop=4), write-readback + RAM-readback verify,
    20 Hz fault watchdog, HAPTIC_MAX_MS=1000 cap + cooldown, reset-low on fault/quiesce,
    hw.nx789j_haptic_stats sysctl.
  * iokit/Kernel/RedwoodSMC.cpp: AHSFirmwareReadyNotifier IOKit service published only after
    AW86927 probe + register config + RAM verify succeed, unblocking iOS 26 (23G90) audiomxd
    HapticServerManager::SetupFirmwareReadyObservation -> Haptic 2.0 Engine / CoreHaptics.
  * Boot-arg: haptic=5 (plus full trial-95/94/93/92/91/90 stack preserved).
"""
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
STAGE_T96 = BASE / "tmp_test/stage2_trial96_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
TORCH_DYLIB = BASE / "tmp_test/libredwood-torch26.dylib"
CAM_PLIST = REPO_WIN / "userland/com.apple.cameracaptured.plist"
HAPTIC_RAM_BIN = PERIPH_DUMP / "haptic_ram.bin"
AID8021_SRC = STAGE2 / "trial-96/AID8021"
INJECT26_T96 = BASE / "tmp_test/libredwood26_t96.dylib"
OUT_DIR = STAGE2 / "trial-96-input"

# Unused legacy iOS 16 dylibs present in STAGE_T71/lib (0 references in iOS 26 inject.conf/LaunchDaemons)
UNUSED_LEGACY_DYLIBS = (
    "libredwood-app.dylib",
    "libredwood-fairplay.dylib",
    "libredwood-media.dylib",
    "libredwood-sb.dylib",
    "libredwood-store.dylib",
    "libredwood-tweaks.dylib",
    "libredwood.dylib",
)

# Clean dual-bus 48 kHz speaker DSP graph for VirtualAudio ProductID=9:
# - Bus 0: 48 kHz stereo audio -> NFP -> AUVariableEQV2 (volu) -> AUVolume (vugd) -> out
# - Bus 1: 48 kHz 4-ch speaker telemetry -> TelDead (satisfies ProductID=9 dbic=2 without HAL SP)
CLEAN_SPEAKER_DSPG = b"""graphName speaker_general

; I/O
in in
in inTelemetry
out out

; Boxes
box NFP nfnp 1 1 ; Non Finite Protection
box AUVariableEQV2 (aufx vrq2 appl) 1 1
box AUVolume (aufx voli appl) 1 1
box TelDead dead 1 0

; Formats
format inputFormat (48000 2)
format outputFormat (48000 2)
format telFormat (48000 4)

; Wires
wire (in 0) (NFP 0) inputFormat
wire (NFP 0) (AUVariableEQV2 0) inputFormat
wire (AUVariableEQV2 0) (AUVolume 0) outputFormat
wire (AUVolume 0) (out 0) outputFormat
wire (inTelemetry 0) (TelDead 0) telFormat

; Parameters
param volu 0
wireGraphParam volu (AUVariableEQV2 7 0 0)

param veqg 0
wireGraphParam veqg (AUVariableEQV2 5 0 0)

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
    assert STAGE_T71.is_dir(), f"missing {STAGE_T71}"
    assert KERNEL.is_file(), f"missing {KERNEL}"
    assert LOADER.is_file(), f"missing {LOADER}"
    assert FONT_LOAD_BIN.is_file(), f"missing {FONT_LOAD_BIN}"
    assert TORCH_DYLIB.is_file(), f"missing {TORCH_DYLIB}"
    assert CAM_PLIST.is_file(), f"missing {CAM_PLIST}"
    assert HAPTIC_RAM_BIN.is_file(), f"missing {HAPTIC_RAM_BIN}"
    assert AID8021_SRC.is_dir(), f"missing {AID8021_SRC}"
    assert INJECT26_T96.is_file(), f"missing {INJECT26_T96} (run build_inject26_t96.py first)"

    # Verify genuine NX789J haptic_ram.bin checksum before packing
    hraw = HAPTIC_RAM_BIN.read_bytes()
    assert len(hraw) == 1049, f"unexpected haptic_ram.bin size: {len(hraw)}"
    stored_sum = (hraw[0] << 8) | hraw[1]
    calc_sum = sum(hraw[2:]) & 0xFFFF
    assert stored_sum == calc_sum == 0xC08D, f"haptic_ram.bin checksum mismatch: {stored_sum:#x} vs {calc_sum:#x}"

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if STAGE_T96.exists():
        shutil.rmtree(STAGE_T96)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T96)], check=True)

    # Install genuine NX789J haptic_ram.bin into fw/ (--plain fw -> contiguous in RAM disk)
    shutil.copy2(HAPTIC_RAM_BIN, STAGE_T96 / "fw/haptic_ram.bin")
    os.chmod(STAGE_T96 / "fw/haptic_ram.bin", 0o644)

    # Install updated libredwood26.dylib (native SpringBoard haptics enabled when /dev/redwood-haptic exists)
    shutil.copy2(INJECT26_T96, STAGE_T96 / "lib/libredwood26.dylib")
    os.chmod(STAGE_T96 / "lib/libredwood26.dylib", 0o755)
    print(f"Using updated libredwood26.dylib ({INJECT26_T96.stat().st_size} B)")

    # Reclaim payload headroom by removing unused legacy iOS 16 dylibs from STAGE_T96 only
    reclaimed = 0
    for dead_lib in UNUSED_LEGACY_DYLIBS:
        p = STAGE_T96 / "lib" / dead_lib
        if p.is_file():
            reclaimed += p.stat().st_size
            p.unlink()
    print(f"Pruned {len(UNUSED_LEGACY_DYLIBS)} unused legacy iOS 16 dylibs ({reclaimed} B uncompressed)")

    # Install genuine iOS 26 AID8021 audio/haptic tunings into /redwood/tunings/AID8021
    # (zero UFS partition edits; VirtualAudio resolves ../../../redwood/tunings/AID8021).
    # Keep genuine actuator_general.{dspg,austrip}, ADM/HAL/Sidetone configs, and all .dspg/.propstrip;
    # replace unused large mic/camera/speaker .austrip files with 42-byte empty binary plists so
    # they store inline in APFS attributes and keep payload well below 95.9 MB.
    aid_dst = STAGE_T96 / "tunings/AID8021"
    if aid_dst.exists():
        shutil.rmtree(aid_dst)
    shutil.copytree(AID8021_SRC, aid_dst)
    empty_pl = plistlib.dumps({}, fmt=plistlib.FMT_BINARY)
    replaced_austrips = 0
    for p in aid_dst.rglob("*.austrip"):
        if p.name != "actuator_general.austrip":
            p.write_bytes(empty_pl)
            replaced_austrips += 1
    vad_dst = aid_dst / "VAD"
    for gname in ("speaker_general", "speaker_general_bottom", "speaker_raw", "speaker_measurement"):
        (vad_dst / f"{gname}.dspg").write_bytes(CLEAN_SPEAKER_DSPG)
    for name in (
        "speaker_general", "speaker_ringtone", "speaker_alarm", "speaker_movie",
        "speaker_siri", "speaker_echo_cancellation", "speaker_raw", "speaker_measurement",
    ):
        (vad_dst / f"{name}.austrip").write_bytes(empty_pl)
        (vad_dst / f"{name}.propstrip").write_bytes(empty_pl)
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
    for root_d, dirs_d, files_d in os.walk(STAGE_T96 / "tunings"):
        os.chmod(root_d, 0o755)
        for fn in files_d:
            os.chmod(os.path.join(root_d, fn), 0o644)
    print(f"Installed /redwood/tunings/AID8021 (genuine actuator_general + dual-bus speaker_general, compacted {replaced_austrips} unused austrips)")

    shutil.copy2(FONT_LOAD_BIN, STAGE_T96 / "bin/font_load")
    os.chmod(STAGE_T96 / "bin/font_load", 0o755)
    (STAGE_T96 / "etc/rc").write_text(
        "# Run Turnip/RedwoodGPU smoke test, load persistent CJK fonts, and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T96 / "etc/rc", 0o755)

    # Preserve trial-95 iOS 26 cameracaptured torch bridge
    shutil.copy2(TORCH_DYLIB, STAGE_T96 / "lib/libredwood-torch26.dylib")
    os.chmod(STAGE_T96 / "lib/libredwood-torch26.dylib", 0o755)

    cam_dst = STAGE_T96 / "LaunchDaemons/com.apple.cameracaptured.plist"
    shutil.copy2(CAM_PLIST, cam_dst)
    os.chmod(cam_dst, 0o644)

    inject_path = STAGE_T96 / "etc/inject.conf"
    inject_txt = inject_path.read_text(errors="replace").strip()
    torch_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured"
    if torch_group not in inject_txt:
        inject_txt = f"{inject_txt} ; {torch_group}\n"
    else:
        inject_txt += "\n"
    assert len(inject_txt.encode("utf-8")) < 1000, f"inject.conf too long: {len(inject_txt)} B"
    inject_path.write_text(inject_txt)
    print(f"INJECT_CONF ({len(inject_txt)} B) verified")

    # Preserve Simplified Chinese + Pinyin defaults from trial-93/94/95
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
    }, fmt=plistlib.FMT_BINARY)
    for home in ("mobile", "root"):
        pdir = STAGE_T96 / f"var/{home}/Library/Preferences"
        pdir.mkdir(parents=True, exist_ok=True)
        gp_path = pdir / ".GlobalPreferences.plist"
        gp_path.write_bytes(gp_bytes)
        os.chmod(gp_path, 0o644)
        va_path = pdir / "com.apple.audio.virtualaudio.plist"
        va_path.write_bytes(va_prefs)
        os.chmod(va_path, 0o644)

    kbd_pref_path = STAGE_T96 / "var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist"
    kbd_prefs = plistlib.loads(kbd_pref_path.read_bytes()) if kbd_pref_path.is_file() else {}
    kbd_prefs.update({
        "DidShowContinuousPathIntroduction": True,
        "KeyboardPrediction": True,
        "KeyboardShowPredictionBar": True,
    })
    kbd_pref_path.write_bytes(plistlib.dumps(kbd_prefs, fmt=plistlib.FMT_BINARY))
    os.chmod(kbd_pref_path, 0o644)

    var_skel_path = STAGE_T96 / "etc/var.skel"
    skel_text = var_skel_path.read_text(errors="replace")
    if not skel_text.endswith("\n"):
        skel_text += "\n"
    add_lines = [
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/.GlobalPreferences.plist\t/var/mobile/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/.GlobalPreferences.plist\t/var/root/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist\t/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/com.apple.audio.virtualaudio.plist\t/var/root/Library/Preferences/com.apple.audio.virtualaudio.plist",
    ]
    for ln in add_lines:
        if ln not in skel_text:
            skel_text += ln + "\n"
    var_skel_path.write_text(skel_text)
    assert var_skel_path.stat().st_size < 16000

    root_t96 = OUT_DIR / "root-trial96.apfs"
    if root_t96.exists():
        root_t96.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t96),
        f"redwood={STAGE_T96}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t96),
        f"redwood={STAGE_T96}",
    ], check=True)

    now_epoch = int(time.time())
    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        "nx789jtouch=1 touch_poll_us=2000 nx789jbuttons=1 torch=3 haptic=5 cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 dadagpu_keep=1 dadagpu_bin=0xe8 dadagpu_hwcg=1 dadagpu_ifpc=1 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadagpu_low=1 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} nxlog-id=t96"
    )
    assert len(cmdline) + 96 < 1024, f"cmdline too long: {len(cmdline)} B"
    assert "wifi=1" not in cmdline
    print(f"CMDLINE ({len(cmdline)} B): {cmdline}")

    boot_out = OUT_DIR / "boot.img"
    shutil.copy2(TRIAL15_BOOT, boot_out)
    assert sha256_file(boot_out) == "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

    payload_out = OUT_DIR / "nx789j-stage2-dsu-payload.bin"
    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(payload_out),
        f"loader.efi={LOADER}",
        f"kernel={KERNEL}",
        f"ramdisk={root_t96}",
        "--cmdline", cmdline,
    ], check=True)
    payload_sz = payload_out.stat().st_size
    print(f"PAYLOAD_BYTES={payload_sz} (limit 95900000)")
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
    assert entries["ramdisk"][1] == sha256_file(root_t96)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    lsha = sha256_file(LOADER)
    meta = {
        "trial": "trial-96",
        "purpose": "SM8750 AW86927 Linear Haptic Motor (0x9270 @ 0x5a, GPIO72/73/RST178) + AHSFirmwareReadyNotifier iOS 26 Haptics",
        "kernel_sha": ksha,
        "loader_sha": lsha,
        "haptic_ram_sha": sha256_file(HAPTIC_RAM_BIN),
        "libredwood26_sha": sha256_file(STAGE_T96 / "lib/libredwood26.dylib"),
        "ramdisk_sha": sha256_file(root_t96),
        "payload_bytes": payload_sz,
        "vboot_sha": vsha,
        "cmdline": cmdline,
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"PACK_trial96_OK loader_sha={lsha} kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_sz}")


if __name__ == "__main__":
    main()
