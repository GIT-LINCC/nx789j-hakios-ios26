#!/usr/bin/env python3
"""Pack NX789J stage2 trial-92:
- Fix GT9916 touch missed taps & unresponsive swipes (e.g. fast typing '13968999518'):
  * bsd/dev/hakios_nx789j_touch.c: enable SM8750 TLMM raw status falling-edge latch
    (GPIO_INTR_CFG bit 4=raw_status, bits 3:2=2 neg edge, bit 1=1 polarity, bit 0=0 IRQ off;
    aligned with Linux pinctrl-sm8750.c & upstream iola1999 annibale_goodix.c) so brief GT9916
    PIN_INT pulses between polls are never lost.
  * Replace tick-counted idle fallback (40 * 10ms = 400ms blind gap / 80ms typing gap) with
    wall-clock fallback (16 ms idle / 8 ms active), 2 s post-touch 2 ms hot window, 6 ms
    screen-on idle check (<1 frame), and unchanged 50 ms screen-off sleep for net-positive charging.
- Preserves all trial-91/90 wins: Settings Wi-Fi UI join (kern_event MCLBYTES + AUTH_TYPE),
  unattended Slot A boot, net-positive USB2 charging, persistent cold-boot CJK fonts, MiniIOSurface 12B.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
REPO = BASE / "repo"
MKAPFS = REPO / "userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = REPO / "userland/tools/apfs/check-image.sh"
MKPAYLOAD = REPO / "base/xnuloader/mkpayload.py"
LOADER = BASE / "out/loader-nx789j.efi"
KERNEL = BASE / "out/mach.development.bcm2837"
STAGE2 = Path("/mnt/l/hakios-artifacts/nx789j/stage2")
TRIAL15_BOOT = STAGE2 / "trial-15-input/boot.img"
STAGE_T71 = BASE / "tmp_test/stage2_trial71_root"
STAGE_T92 = BASE / "tmp_test/stage2_trial92_root"
FONT_LOAD_BIN = BASE / "tmp_test/font_load"
OUT_DIR = STAGE2 / "trial-92-input"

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
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    if STAGE_T92.exists():
        shutil.rmtree(STAGE_T92)
    subprocess.run(["cp", "-a", str(STAGE_T71), str(STAGE_T92)], check=True)
    shutil.copy2(FONT_LOAD_BIN, STAGE_T92 / "bin/font_load")
    os.chmod(STAGE_T92 / "bin/font_load", 0o755)
    (STAGE_T92 / "etc/rc").write_text(
        "# Run Turnip/RedwoodGPU smoke test, load persistent CJK fonts, and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/font_load\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(STAGE_T92 / "etc/rc", 0o755)

    root_t92 = OUT_DIR / "root-trial92.apfs"
    if root_t92.exists():
        root_t92.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t92),
        f"redwood={STAGE_T92}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t92),
        f"redwood={STAGE_T92}",
    ], check=True)

    now_epoch = int(time.time())
    cmdline = (
        "rd=md0 ufs=2 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        "nx789jtouch=1 touch_poll_us=2000 nx789jbuttons=1 cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 dadagpu_keep=1 dadagpu_bin=0xe8 dadagpu_hwcg=1 dadagpu_ifpc=1 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadagpu_low=1 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} nxlog-id=t92"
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
        f"ramdisk={root_t92}",
        "--cmdline", cmdline,
    ], check=True)
    print(f"PAYLOAD_BYTES={payload_out.stat().st_size} (limit 95900000)")
    assert payload_out.stat().st_size <= 95_900_000, f"payload too large: {payload_out.stat().st_size} B"
    assert payload_out.stat().st_size <= pack_nx789j_bootimg.PAYLOAD_MAX - 0x1000

    vboot_out = OUT_DIR / "vendor_boot.img"
    pack_nx789j_bootimg.pack_vendor_boot_img(payload_out, vboot_out)
    assert vboot_out.stat().st_size == 100_663_296
    (OUT_DIR / "payload.json").write_text(json.dumps({"kernel_args": cmdline}, indent=2) + "\n")

    vparts = vendor_boot.parse(vboot_out.read_bytes())
    assert vparts["ramdisk"] == payload_out.read_bytes()
    entries = parse_xnup(vparts["ramdisk"])
    assert entries["loader.efi"][1] == sha256_file(LOADER)
    assert entries["kernel"][1] == sha256_file(KERNEL)
    assert entries["ramdisk"][1] == sha256_file(root_t92)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    lsha = sha256_file(LOADER)
    print(f"PACK_trial92_OK loader_sha={lsha} kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_out.stat().st_size}")


if __name__ == "__main__":
    main()
