#!/usr/bin/env python3
"""Pack NX789J stage2 trial-69:
- All trial-68 Wi-Fi & battery fixes (reusing verified root-trial68.apfs with airplayd disabled), PLUS:
  1. SM8750 USB Dual-CDC cold/clock-gated self-wake (QcomSm8750Phy.c + QcomXnuUsbDebug.c) when ABL leaves USB clocks gated or in non-device mode (e.g. AC powered=true, USB powered=false);
  2. Preserve dwlan's MC0/SH0 0x1000 PCIe DMA vote without idle clobber or rpmh console spam when dadawifi != 0.
"""
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
REPO = BASE / "repo"
USERLAND_ROOT = REPO / "userland/userland/root"
MKPAYLOAD = REPO / "base/xnuloader/mkpayload.py"
LOADER = BASE / "out/loader-nx789j.efi"
KERNEL = BASE / "out/mach.development.bcm2837"
STAGE2 = Path("/mnt/l/hakios-artifacts/nx789j/stage2")
TRIAL15_BOOT = STAGE2 / "trial-15-input/boot.img"
ROOT_T68 = STAGE2 / "trial-68-input/root-trial68.apfs"
OUT_DIR = STAGE2 / "trial-69-input"
EXPECTED_T57_VENDOR_BOOT_SHA256 = "5f1138a85c47fea04a73a2c06706ac1961c8af3d0f4ed0be037e1739d6d04da6"
EXPECTED_T68_VENDOR_BOOT_SHA256 = "2b670745cab4b9dfd0a6c721bf2805e9ca05cb0e6bb06b6f07efab1e928adfa5"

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
    assert ROOT_T68.is_file(), f"missing {ROOT_T68}"
    assert KERNEL.is_file(), f"missing {KERNEL}"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    root_t69 = OUT_DIR / "root-trial69.apfs"
    shutil.copy2(ROOT_T68, root_t69)

    now_epoch = int(time.time())
    cmdline = (
        "rd=md0 ufs=2 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        "nx789jtouch=1 touch_poll_us=2000 nx789jbuttons=1 cpus=8 bootcpu=2 "
        "dadagpu=6 dadagpu_keep=1 dadagpu_bin=0xe8 metal=1 metal_profile=1 "
        "dadascan=1 fb_hz=60 fb_threads=2 "
        "dadacpu=3 dadacpu_khz=2200000 dadaboost=500 dadaboost_khz=1800000 dadagpu_mhz=734 dadaboost_gpu=8 dadagpu_low=1 dadahot=820 dadacool=760 dadatoohot=920 dadaanyhot=980 "
        "dadaddr=0x1000 pandora_tu_debug=nocb "
        "surf_keep_b3a8=1 adsp=1 dadawifi=4 dadawifi_swctrl=1 dadawifi_pdc=3 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_coexidle=1 dadawifi_noclkgate=1 dadawifi_sar=24 dadawifi_maxbw=40 dadawifi_credits=1 dadawifi_vcmode=5 dadawifi_settle=150 dadawifi_nonss=1 dadawifi_noidleps=1 net_trace=128 net_names=1 qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} "
        "nxlog-id=hakios-t69"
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
        f"ramdisk={root_t69}",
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
    assert entries["ramdisk"][1] == sha256_file(root_t69)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    assert sha256_file(USERLAND_ROOT / "etc/inject.conf") == "553a19d65133ec9655c6c876f65a0b239fb09cce1dfd546fa74f4ad6043cecf4"
    assert sha256_file(STAGE2 / "trial-57-input/vendor_boot.img") == EXPECTED_T57_VENDOR_BOOT_SHA256
    assert sha256_file(STAGE2 / "trial-68-input/vendor_boot.img") == EXPECTED_T68_VENDOR_BOOT_SHA256

    vsha = sha256_file(vboot_out)
    ksha = sha256_file(KERNEL)
    print(f"PACK_trial69_OK kernel_sha={ksha} vboot_sha={vsha} payload_bytes={payload_out.stat().st_size}")


if __name__ == "__main__":
    main()
