#!/usr/bin/env python3
"""Pack NX789J stage2 trial-68:
- Wi-Fi: 40 MHz HT40 cap (dadawifi_maxbw=40), 12 dBm TX cap (dadawifi_sar=24),
  wifi7/dp_rx.c upstream a8900fcf17 + PCIe RC msdu_done barrier,
  IFF_RUNNING link sync, 4-byte scalar ioctl fix + iOS 26 wifid/configd getters + duplicate join coalescing.
- Power/Battery: 60 Hz panel/FB (fb_hz=60 fb_threads=2), 2.2 GHz CPU ceiling + 500 ms 1.8 GHz touch boost,
  dynamic RPMh MC0/SH0 floor (0x1000 active -> 0x200 idle), GPU floor speed 1,
  adaptive touch SPI & Wi-Fi idle polling, and mask crashing com.apple.airplayd respawn loop.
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
USERLAND_ROOT = REPO / "userland/userland/root"
MKAPFS = REPO / "userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = REPO / "userland/tools/apfs/check-image.sh"
MKPAYLOAD = REPO / "base/xnuloader/mkpayload.py"
LOADER = BASE / "out/loader-nx789j.efi"
KERNEL = BASE / "out/mach.development.bcm2837"
STAGE2 = Path("/mnt/l/hakios-artifacts/nx789j/stage2")
TRIAL15_BOOT = STAGE2 / "trial-15-input/boot.img"
STAGE_T66 = BASE / "tmp_test/stage2_trial66_root"
STAGE_T68 = BASE / "tmp_test/stage2_trial68_root"
OUT_DIR = STAGE2 / "trial-68-input"
EXPECTED_T57_VENDOR_BOOT_SHA256 = "5f1138a85c47fea04a73a2c06706ac1961c8af3d0f4ed0be037e1739d6d04da6"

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
    assert magic == 0x50554E58, f"bad XNUP magic: {magic:#x}"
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
    assert STAGE_T66.is_dir(), f"missing {STAGE_T66}"
    assert KERNEL.is_file(), f"missing {KERNEL}"
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    if STAGE_T68.exists():
        shutil.rmtree(STAGE_T68)
    subprocess.run(["cp", "-a", str(STAGE_T66), str(STAGE_T68)], check=True)

    # Disable com.apple.airplayd.plist so it stops crashing (SIGSEGV in APEndpointManager finalize
    # without AWDL/AirPlayClock) every 5s once en0 comes up and waking audiomxd + Prime cores.
    airplay_plist = STAGE_T68 / "LaunchDaemons/com.apple.airplayd.plist"
    assert airplay_plist.is_file(), f"missing {airplay_plist}"
    raw_ap = airplay_plist.read_bytes()
    ap_fmt = plistlib.FMT_BINARY if raw_ap.startswith(b"bplist") else plistlib.FMT_XML
    ap_data = plistlib.loads(raw_ap)
    ap_data["Disabled"] = True
    airplay_plist.write_bytes(plistlib.dumps(ap_data, fmt=ap_fmt))
    os.chmod(airplay_plist, 0o644)

    root_t68 = OUT_DIR / "root-trial68.apfs"
    if root_t68.exists():
        root_t68.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t68),
        f"redwood={STAGE_T68}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t68),
        f"redwood={STAGE_T68}",
    ], check=True)

    now_epoch = int(time.time())
    cmdline = (
        "rd=md0 ufs=2 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        "nx789jtouch=1 touch_poll_us=2000 nx789jbuttons=1 cpus=8 bootcpu=2 "
        "dadagpu=6 dadagpu_keep=1 dadagpu_bin=0xe8 metal=1 metal_profile=1 "
        "dadascan=1 fb_hz=60 fb_threads=2 "
        "dadacpu=3 dadacpu_khz=2200000 dadaboost=500 dadaboost_khz=1800000 dadagpu_mhz=734 dadaboost_gpu=8 dadagpu_low=1 dadahot=820 dadacool=760 dadatoohot=920 dadaanyhot=980 "
        "dadaddr=0x1000 dadaddr_idle=0x200 pandora_tu_debug=nocb "
        "surf_keep_b3a8=1 adsp=1 dadawifi=4 dadawifi_swctrl=1 dadawifi_pdc=3 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_coexidle=1 dadawifi_noclkgate=1 dadawifi_sar=24 dadawifi_maxbw=40 dadawifi_credits=1 dadawifi_vcmode=5 dadawifi_settle=150 dadawifi_nonss=1 dadawifi_noidleps=1 net_trace=128 net_names=1 qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} "
        "nxlog-id=hakios-t68"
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
        f"ramdisk={root_t68}",
        "--cmdline", cmdline,
    ], check=True)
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
    assert entries["ramdisk"][1] == sha256_file(root_t68)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    assert sha256_file(USERLAND_ROOT / "etc/inject.conf") == "553a19d65133ec9655c6c876f65a0b239fb09cce1dfd546fa74f4ad6043cecf4"
    assert sha256_file(STAGE2 / "trial-57-input/vendor_boot.img") == EXPECTED_T57_VENDOR_BOOT_SHA256

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    print(f"PACK_trial68_OK kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_out.stat().st_size}")


if __name__ == "__main__":
    main()
