#!/usr/bin/env python3
"""Pack NX789J stage2 trial-95:
- PM8550 SPMI v7 Flashlight / Torch (0x1ee + PM8550 temp alarm 0x10a):
  * bsd/dev/redwood_torch.c: SM8750 SPMI v7 (cnfg+4*n owner, core+0x2000+4*n map, obsrvr+0x20*n,
    chnls+0x1000*n), register whitelist, pre-write PPID re-verify, write read-back verification,
    redwood_spmi_lock() serialization, 10 Hz fault/OTST/VPH/PMIC-temp/battery-temp watchdog,
    torch_max_s auto-cutoff, quiesce-to-dark on reboot/panic, hw.nx789j_torch_stats sysctl.
  * bsd/dev/redwood_buttons.c: align SPMI v7 ARB_OWNER(n) to cnfg + 4*n.
  * userland/inject_torch26.c -> /redwood/lib/libredwood-torch26.dylib (injected into cameracaptured):
    interposes _os_feature_enabled_impl("CameraCapture","cameracaptured") & MTLCreateSystemDefaultDevice,
    hooks +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor] for iOS 26 (23G90) FigFlashlight.m
    with verified 6 iOS 26 selectors -> /dev/redwood-torch.
  * LaunchDaemons/com.apple.cameracaptured.plist (KeepAlive=false, on-demand com.apple.coremedia.flashlight).
  * Boot-arg: torch=3 (read-only register probe at boot; ZERO PMIC writes until explicitly requested;
    loader.c automatically injects /product/camera "flash" for Control Center & AVFlashlight).
- Preserves 100% of trial-94/93/92/91/90 wins.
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
TRIAL15_BOOT = STAGE2 / "trial-15-input/boot.img"
STAGE_T71 = BASE / "tmp_test/stage2_trial71_root"
STAGE_T95 = BASE / "tmp_test/stage2_trial95_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
TORCH_DYLIB = BASE / "tmp_test/libredwood-torch26.dylib"
CAM_PLIST = REPO_WIN / "userland/com.apple.cameracaptured.plist"
OUT_DIR = STAGE2 / "trial-95-input"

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
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    if STAGE_T95.exists():
        shutil.rmtree(STAGE_T95)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T95)], check=True)
    shutil.copy2(FONT_LOAD_BIN, STAGE_T95 / "bin/font_load")
    os.chmod(STAGE_T95 / "bin/font_load", 0o755)
    (STAGE_T95 / "etc/rc").write_text(
        "# Run Turnip/RedwoodGPU smoke test, load persistent CJK fonts, and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T95 / "etc/rc", 0o755)

    # Install iOS 26 cameracaptured torch bridge dylib + on-demand LaunchDaemon + inject.conf entry
    shutil.copy2(TORCH_DYLIB, STAGE_T95 / "lib/libredwood-torch26.dylib")
    os.chmod(STAGE_T95 / "lib/libredwood-torch26.dylib", 0o755)

    cam_dst = STAGE_T95 / "LaunchDaemons/com.apple.cameracaptured.plist"
    shutil.copy2(CAM_PLIST, cam_dst)
    os.chmod(cam_dst, 0o644)

    inject_path = STAGE_T95 / "etc/inject.conf"
    inject_txt = inject_path.read_text(errors="replace").strip()
    torch_group = "/redwood/lib/libredwood-torch26.dylib cameracaptured"
    if torch_group not in inject_txt:
        inject_txt = f"{inject_txt} ; {torch_group}\n"
    else:
        inject_txt += "\n"
    assert len(inject_txt.encode("utf-8")) < 1000, f"inject.conf too long: {len(inject_txt)} B"
    inject_path.write_text(inject_txt)
    print(f"INJECT_CONF ({len(inject_txt)} B) updated with cameracaptured")

    # Preserve Simplified Chinese + Pinyin defaults from trial-93/94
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
    for home in ("mobile", "root"):
        pdir = STAGE_T95 / f"var/{home}/Library/Preferences"
        pdir.mkdir(parents=True, exist_ok=True)
        gp_path = pdir / ".GlobalPreferences.plist"
        gp_path.write_bytes(gp_bytes)
        os.chmod(gp_path, 0o644)

    kbd_pref_path = STAGE_T95 / "var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist"
    kbd_prefs = plistlib.loads(kbd_pref_path.read_bytes()) if kbd_pref_path.is_file() else {}
    kbd_prefs.update({
        "DidShowContinuousPathIntroduction": True,
        "KeyboardPrediction": True,
        "KeyboardShowPredictionBar": True,
    })
    kbd_pref_path.write_bytes(plistlib.dumps(kbd_prefs, fmt=plistlib.FMT_BINARY))
    os.chmod(kbd_pref_path, 0o644)

    var_skel_path = STAGE_T95 / "etc/var.skel"
    skel_text = var_skel_path.read_text(errors="replace")
    if not skel_text.endswith("\n"):
        skel_text += "\n"
    add_lines = [
        "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/.GlobalPreferences.plist\t/var/mobile/Library/Preferences/.GlobalPreferences.plist",
        "f\t644\t0\t0\t/private/var/root/Library/Preferences/.GlobalPreferences.plist\t/var/root/Library/Preferences/.GlobalPreferences.plist",
    ]
    for ln in add_lines:
        if ln not in skel_text:
            skel_text += ln + "\n"
    var_skel_path.write_text(skel_text)
    assert var_skel_path.stat().st_size < 16000

    root_t95 = OUT_DIR / "root-trial95.apfs"
    if root_t95.exists():
        root_t95.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t95),
        f"redwood={STAGE_T95}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t95),
        f"redwood={STAGE_T95}",
    ], check=True)

    now_epoch = int(time.time())
    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        "nx789jtouch=1 touch_poll_us=2000 nx789jbuttons=1 torch=3 cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 dadagpu_keep=1 dadagpu_bin=0xe8 dadagpu_hwcg=1 dadagpu_ifpc=1 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadagpu_low=1 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} nxlog-id=t95"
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
        f"ramdisk={root_t95}",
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
    assert entries["ramdisk"][1] == sha256_file(root_t95)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    lsha = sha256_file(LOADER)
    meta = {
        "trial": "trial-95",
        "purpose": "PM8550 SPMI v7 Flashlight/Torch (0x1ee/0x10a) + iOS 26 cameracaptured FigFlashlight bridge",
        "kernel_sha": ksha,
        "loader_sha": lsha,
        "torch_dylib_sha": sha256_file(TORCH_DYLIB),
        "ramdisk_sha": sha256_file(root_t95),
        "payload_bytes": payload_sz,
        "vboot_sha": vsha,
        "cmdline": cmdline,
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"PACK_trial95_OK loader_sha={lsha} kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_sz}")


if __name__ == "__main__":
    main()
