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
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]
UNIXNU_SCRIPTS = Path(r"H:\UniXNU\scripts")
DEFAULT_OUT_DIR = Path(r"L:\hakios-artifacts\nx789j\perf\t155-full-platform")
STOCK_VENDOR_BOOT = Path(r"M:\unixnu-artifacts\nx789j-21H461\phase5-trials\device-backup-20261116\vendor_boot_a.img")
GOLDEN_BOOT_IMG = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-153-input\boot.img")
GOLDEN_BOOT_SHA = "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

# Immutable verified SHA-256 locks preserved across t155-full-platform
EXPECTED_SPG3_SHA = "168419efc3765a88741093e19503d6c938e7cc627189e46ee51825ab1cc1eef4"
EXPECTED_SPG4Z_SHA = "9c2a0f80a5e5f84f4e8a54102be0148b544811ce293614b051582b2f15c90266"
EXPECTED_CAM3AD_PLIST_SHA = "6749f344d1fa296d6711dc00937108a8728da3e0ee013fd1a964300608756556"
EXPECTED_TURNIP_GPU3_SHA = "1dcf11225ba7bce4f6cb272dc7405519de7ed13235a146db68259c8bcf349f71"
EXPECTED_METAL_GPU3_SHA = "7c7042e258347ad2cc85d95685d44caeaa99e9b773f012faf2621bd25bc19514"

VENDOR_BOOT_BYTES = 100_663_296
LOADER_CMDLINE_MARGIN = 96
BOOT_LINE_MAX_EFFECTIVE = 1023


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


def build_remote_payload(epoch_val: int) -> dict:
    remote_script = rf'''#!/usr/bin/env bash
set -euo pipefail

RO_BASE="/root/hakios-nx789j"
RO_GPU_OUT="/root/hakios-nx789j-gpu/out"
SYSOPT="/root/hakios-nx789j-sysopt"
SYNC="$SYSOPT/sync"
K_OUT="$SYSOPT/build/out/mach.development.bcm2837"
PACK="$SYSOPT/pack_t155_full"
BIN_OUT="$PACK/userland_out"
STAGE="$PACK/stage_root"
TOOLS="$PACK/tools"
IOS_SDK="$RO_BASE/sdk/iPhoneOS.sdk"
RO_SENTINEL="$RO_BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"

PRE_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "=== [1/7] RO Sentinel (pre): $PRE_SENTINEL ==="

for req in \
  "$K_OUT" \
  "$IOS_SDK" \
  "$RO_BASE/out/loader-nx789j.efi" \
  "$RO_BASE/tmp_test/stage2_trial154_root" \
  "$RO_BASE/tmp_test/trial-154-out/cmdline.txt" \
  "$RO_GPU_OUT/libvulkan_freedreno_gpu3.dylib" \
  "$RO_GPU_OUT/RedwoodMetal_gpu3" \
  "$SYNC/userland/init.c" \
  "$SYNC/userland/cam3ad/cam3ad_main.c" \
  "$SYNC/userland/camera_device.c" \
  "$SYNC/userland/audio_plugin.c" \
  "$SYNC/userland/bluetool_nx789j.c" \
  "$SYNC/userland/redwood_gnssd.c" \
  "$SYNC/userland/inject_location26.c" \
  "$SYNC/userland/inject_fp26.c" \
  "$SYNC/userland/redwood_nfcd_bridge.c" \
  "$SYNC/scripts/pack/sysopt_rootfs_patch.py"; do
  test -e "$req" || {{ echo "MISSING: $req" >&2; exit 1; }}
done

rm -rf "$PACK"
mkdir -p "$PACK" "$BIN_OUT" "$TOOLS"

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

# 2.2 10-TU arm64 cam3ad (t155 N3b ltm_v=1 + multi-cam per-sensor Chromatix)
xnu-clang -arch arm64 -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$USR/cam3ad" -I"$USR" \
  "$USR/cam3ad/cam3ad_main.c" \
  "$USR/cam3ad/cam3ad_ccm.c" \
  "$USR/cam3ad/cam3ad_hwliq.c" \
  "$USR/cam3ad/cam3ad_ofehwl.c" \
  "$USR/cam3ad/cam3ad_ipehwl.c" \
  "$USR/cam3ad/cam3ad_csl_shim.c" \
  "$USR/cam3ad/cam3ad_spectra_exec.c" \
  "$USR/cam3ad/cam3ad_swreg.c" \
  "$USR/cam3ad/bionic_elf.c" \
  "$USR/cam3ad/bionic_shims.c" \
  -lm -o "$BIN_OUT/cam3ad"
"$CODESIGN" -f -s - "$BIN_OUT/cam3ad"
"$CODESIGN" -v "$BIN_OUT/cam3ad"
file "$BIN_OUT/cam3ad" | grep -q "64-bit arm64 executable"
! strings "$BIN_OUT/cam3ad" | grep -qi "annibale"
echo "  [2/9] cam3ad (10-TU arm64) OK ($(stat -c%s "$BIN_OUT/cam3ad") B)"

# 2.3 8-TU arm64e libredwood-torch26.dylib (N3b + 4K60/240fps/EIS + 4-cam/UDC/Flash/Night/Portrait/LivePhoto)
printf 'int FigCapturePreloadShaders(void) {{ return 0; }}\n' > "$PACK/cmcapture_stub.c"
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 -dynamiclib \
  -install_name /System/Library/PrivateFrameworks/CMCapture.framework/CMCapture \
  -o "$PACK/CMCapture.dylib" "$PACK/cmcapture_stub.c"
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood-torch26.dylib \
  -I"$SYS_INC" -I"$USR" -I"$VK_INC" \
  -framework CoreFoundation -framework CoreMedia -framework CoreVideo \
  -framework IOSurface -framework Metal -framework VideoToolbox \
  -lobjc -lz -lm -lMobileGestalt \
  "$USR/inject_torch26.c" \
  "$USR/camera_device.c" \
  "$USR/camera_isp.c" \
  "$USR/camera_isp_gpu.c" \
  "$USR/camera_isp_spectra.c" \
  "$USR/camera_pdaf.c" \
  "$USR/cam3ad_client.c" \
  "$USR/iris_vt_encoder.c" \
  "$PACK/CMCapture.dylib" \
  -o "$BIN_OUT/libredwood-torch26.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood-torch26.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood-torch26.dylib"
file "$BIN_OUT/libredwood-torch26.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood-torch26.dylib" | grep -q "/redwood/lib/libredwood-torch26.dylib"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood-torch26.dylib" | grep -q "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture"
TORCH_SYMS="$("$NM_BIN" -gU "$BIN_OUT/libredwood-torch26.dylib")"
for sym in \
  _redwood_camera_device_create \
  _nx789j_register_iris_video_encoders \
  _isp_eis_update \
  _isp_downscale_nv12_slice \
  _isp_apply_udc_dehaze_nv12 \
  _isp_apply_night_enhance_nv12 \
  _isp_apply_portrait_bokeh_nv12 \
  _spg4_effective_noise_iso; do
  echo "$TORCH_SYMS" | grep -q "$sym" || {{ echo "MISSING SYM in torch26: $sym" >&2; exit 1; }}
done
! strings "$BIN_OUT/libredwood-torch26.dylib" | grep -qi "annibale"
echo "  [3/9] libredwood-torch26.dylib (8-TU arm64e) OK ($(stat -c%s "$BIN_OUT/libredwood-torch26.dylib") B)"

# 2.4 4-TU arm64e iris_enc_test (Iris HFR L5.2)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$USR" -I"$VK_INC" \
  -framework CoreFoundation -framework CoreMedia -framework CoreVideo -framework VideoToolbox \
  -lm \
  "$USR/iris_enc_test.c" \
  "$USR/iris_vt_encoder.c" \
  "$USR/camera_isp.c" \
  "$USR/camera_isp_gpu.c" \
  -o "$BIN_OUT/iris_enc_test"
"$CODESIGN" -f -s - "$BIN_OUT/iris_enc_test"
"$CODESIGN" -v "$BIN_OUT/iris_enc_test"
file "$BIN_OUT/iris_enc_test" | grep -q "arm64e (caps: PAC00)"
echo "  [4/9] iris_enc_test (4-TU arm64e) OK ($(stat -c%s "$BIN_OUT/iris_enc_test") B)"

# 2.5 arm64e RedwoodAudio bundle (stereo/AEC/5-way route/M7 earpiece + 50ms A/V sync)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -O1 -bundle -Wall -Wextra -Werror -Wno-four-char-constants \
  -I"$SYS_INC" -framework CoreFoundation \
  "$USR/audio_plugin.c" -o "$BIN_OUT/RedwoodAudio"
"$CODESIGN" -f -s - "$BIN_OUT/RedwoodAudio"
"$CODESIGN" -v "$BIN_OUT/RedwoodAudio"
file "$BIN_OUT/RedwoodAudio" | grep -q "arm64e (caps: PAC00)"
"$NM_BIN" -gU "$BIN_OUT/RedwoodAudio" | grep -q "_RedwoodAudio_Create"
echo "  [5/9] RedwoodAudio bundle (arm64e) OK ($(stat -c%s "$BIN_OUT/RedwoodAudio") B)"

# 2.6 arm64e bluetool (BT Phase B1+B2)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fblocks -Wall -Wextra -Werror \
  "$USR/bluetool_nx789j.c" -o "$BIN_OUT/bluetool"
"$CODESIGN" -f -s - "$BIN_OUT/bluetool"
"$CODESIGN" -v "$BIN_OUT/bluetool"
file "$BIN_OUT/bluetool" | grep -q "arm64e (caps: PAC00)"
echo "  [6/9] bluetool (arm64e) OK ($(stat -c%s "$BIN_OUT/bluetool") B)"

# 2.7 arm64e redwood_gnssd (QMI LOC + XTRA + CLSimulationManager bridge)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$DEV_INC" -lobjc -lm \
  "$USR/redwood_gnssd.c" -o "$BIN_OUT/redwood_gnssd"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_gnssd"
"$CODESIGN" -v "$BIN_OUT/redwood_gnssd"
file "$BIN_OUT/redwood_gnssd" | grep -q "arm64e (caps: PAC00)"
echo "  [7/9] redwood_gnssd (arm64e) OK ($(stat -c%s "$BIN_OUT/redwood_gnssd") B)"

# 2.8 arm64e libredwood26_location.dylib (GNSS + compass bridge)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -dynamiclib -Wall -Wextra -Wformat=2 -Wno-format-nonliteral -Werror \
  -install_name /redwood/lib/libredwood26_location.dylib \
  -framework CoreFoundation -framework Foundation -lobjc -lm \
  "$USR/inject_location26.c" -o "$BIN_OUT/libredwood26_location.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_location.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_location.dylib"
file "$BIN_OUT/libredwood26_location.dylib" | grep -q "arm64e (caps: PAC00)"
echo "  [8/9] libredwood26_location.dylib (arm64e) OK ($(stat -c%s "$BIN_OUT/libredwood26_location.dylib") B)"

# 2.9 arm64e redwood_nfcd_bridge (NCI 2.0 / CoreNFC Tag Reader bridge)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$DEV_INC" \
  "$USR/redwood_nfcd_bridge.c" -o "$BIN_OUT/redwood_nfcd_bridge"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_nfcd_bridge"
"$CODESIGN" -v "$BIN_OUT/redwood_nfcd_bridge"
file "$BIN_OUT/redwood_nfcd_bridge" | grep -q "arm64e (caps: PAC00)"
echo "  [9/10] redwood_nfcd_bridge (arm64e) OK ($(stat -c%s "$BIN_OUT/redwood_nfcd_bridge") B)"

# 2.10 arm64e libredwood26_fp.dylib (FileProviderDaemon HFSX /private/var eligibility & Home-role shim)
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
! strings "$BIN_OUT/libredwood26_fp.dylib" | grep -qi "annibale"
echo "  [10/10] libredwood26_fp.dylib (arm64e) OK ($(stat -c%s "$BIN_OUT/libredwood26_fp.dylib") B)"

echo "=== [3/7] Staging stage2_trial154_root (RO copy) + ALL 10 merged userland binaries + Persona/FP + Wave-2/3 + GPU gpu3 ==="
cp -a "$RO_BASE/tmp_test/stage2_trial154_root" "$STAGE"

# 3a. Install all 10 merged & freshly signed userland binaries
install -m 0755 "$BIN_OUT/init_perf1" "$STAGE/sbin/init"
install -m 0755 "$BIN_OUT/cam3ad" "$STAGE/bin/cam3ad"
install -m 0755 "$BIN_OUT/libredwood-torch26.dylib" "$STAGE/lib/libredwood-torch26.dylib"
install -m 0755 "$BIN_OUT/iris_enc_test" "$STAGE/bin/iris_enc_test"
install -m 0755 "$BIN_OUT/RedwoodAudio" "$STAGE/lib/RedwoodAudio.driver/RedwoodAudio"
install -m 0755 "$BIN_OUT/bluetool" "$STAGE/bin/bluetool"
install -m 0755 "$BIN_OUT/redwood_gnssd" "$STAGE/bin/redwood_gnssd"
install -m 0755 "$BIN_OUT/libredwood26_location.dylib" "$STAGE/lib/libredwood26_location.dylib"
install -m 0755 "$BIN_OUT/redwood_nfcd_bridge" "$STAGE/bin/redwood_nfcd_bridge"
install -m 0755 "$BIN_OUT/libredwood26_fp.dylib" "$STAGE/lib/libredwood26_fp.dylib"

# 3a-2. Idempotently wire FileProvider + RunningBoard persona dylib in etc/inject.conf and usermanagerd --init in etc/rc
python3 - "$STAGE/etc/inject.conf" "$STAGE/etc/rc" <<'PYFP'
import sys
from pathlib import Path

ic_p = Path(sys.argv[1])
ic_txt = ic_p.read_text(encoding="utf-8").strip()
old_entry = "/redwood/lib/libredwood26_fp.dylib fileproviderd"
entry = "/redwood/lib/libredwood26_fp.dylib fileproviderd runningboardd"
if entry not in ic_txt:
    if old_entry in ic_txt:
        ic_txt = ic_txt.replace(old_entry, entry, 1)
    else:
        ic_txt = ic_txt + " ; " + entry
assert entry in ic_txt
assert ic_txt.count("/redwood/lib/libredwood26_fp.dylib") == 1
assert len(ic_txt) < 2000, f"inject.conf too long: {{len(ic_txt)}} >= 2000 B"
ic_p.write_text(ic_txt + "\n", encoding="utf-8")
print(f"  etc/inject.conf updated OK ({{len(ic_txt)}} B < 2000 B)")

rc_p = Path(sys.argv[2])
rc_txt = rc_p.read_text(encoding="utf-8")
um_line = "/usr/libexec/usermanagerd --init"
hot_line = "/redwood/bin/hotd --patch-clocks-only"
exec_line = "exec /sbin/launchd.ios"
if um_line not in rc_txt:
    assert hot_line in rc_txt and exec_line in rc_txt, f"Unexpected etc/rc layout: {{rc_txt!r}}"
    rc_txt = rc_txt.replace(hot_line + "\n", hot_line + "\n" + um_line + "\n", 1)
i_hot = rc_txt.find(hot_line)
i_um = rc_txt.find(um_line)
i_exec = rc_txt.find(exec_line)
assert 0 <= i_hot < i_um < i_exec, f"Bad etc/rc ordering: hot={{i_hot}} um={{i_um}} exec={{i_exec}}"
rc_p.write_text(rc_txt, encoding="utf-8")
print(f"  etc/rc updated OK (hot@{{i_hot}} < usermanagerd@{{i_um}} < exec@{{i_exec}})")
PYFP

# 3b. Wave-2/3 LaunchDaemons (bluetoothd on-demand + 8GB Jetsam V53 incl. cam3ad 256MB & MapKit Daemon)
python3 "$SYNC/scripts/pack/sysopt_rootfs_patch.py" \
  --launch-daemons-dir "$STAGE/LaunchDaemons" \
  --bt-mode on-demand > "$PACK/sysopt_rootfs_patch_report.json"
python3 "$SYNC/scripts/pack/sysopt_rootfs_patch.py" \
  --launch-daemons-dir "$STAGE/LaunchDaemons" \
  --verify-only > /dev/null

# 3c. GPU Phase G4 (gpu3 PAC00) read-only copy from /root/hakios-nx789j-gpu/out
TURNIP_SRC="$RO_GPU_OUT/libvulkan_freedreno_gpu3.dylib"
METAL_SRC="$RO_GPU_OUT/RedwoodMetal_gpu3"
test "$(sha256sum "$TURNIP_SRC" | awk '{{print $1}}')" = "{EXPECTED_TURNIP_GPU3_SHA}"
test "$(sha256sum "$METAL_SRC" | awk '{{print $1}}')" = "{EXPECTED_METAL_GPU3_SHA}"
file "$TURNIP_SRC" | grep -q "arm64e (caps: PAC00)"
file "$METAL_SRC" | grep -q "arm64e (caps: PAC00)"
"$CODESIGN" -v "$TURNIP_SRC"
"$CODESIGN" -v "$METAL_SRC"
install -m 0755 "$TURNIP_SRC" "$STAGE/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"
install -m 0755 "$METAL_SRC" "$STAGE/lib/RedwoodMetal.bundle/RedwoodMetal"
test -L "$STAGE/share/gpu2/libvulkan_freedreno.dylib"

# 3d. Strict POST-OVERLAY audit of ALL immutable assets + Jetsam + bluetoothd
test "$(sha256sum "$STAGE/fw/spectra_golden_p3.bin" | awk '{{print $1}}')" = "{EXPECTED_SPG3_SHA}"
test "$(sha256sum "$STAGE/fw/spectra_mfnr_p5.spg4.z" | awk '{{print $1}}')" = "{EXPECTED_SPG4Z_SHA}"
test "$(sha256sum "$STAGE/LaunchDaemons/com.redwood.cam3ad.plist" | awk '{{print $1}}')" = "{EXPECTED_CAM3AD_PLIST_SHA}"
test "$(sha256sum "$STAGE/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib" | awk '{{print $1}}')" = "{EXPECTED_TURNIP_GPU3_SHA}"
test "$(sha256sum "$STAGE/lib/RedwoodMetal.bundle/RedwoodMetal" | awk '{{print $1}}')" = "{EXPECTED_METAL_GPU3_SHA}"
test -s "$STAGE/lib/CMCaptureResources/V53/AVCaptureSession.plist"
test -s "$STAGE/bin/spectra_test"
test -s "$STAGE/bin/pdaf_probe"
python3 - "$STAGE/LaunchDaemons/com.apple.jetsamproperties.V53.plist" "$STAGE/LaunchDaemons/com.apple.bluetoothd.plist" <<'PYCHK'
import plistlib, sys
from pathlib import Path
v53 = plistlib.loads(Path(sys.argv[1]).read_bytes())["Version4"]
assert v53["Daemon"]["Override"]["com.redwood.cam3ad"]["ActiveSoftMemoryLimit"] == 256
assert v53["Daemon"]["Override"]["com.redwood.cam3ad"]["JetsamPriority"] == 140
assert v53["Daemon"]["Override"]["com.apple.MapKit.SnapshotService"]["ActiveSoftMemoryLimit"] == 64
assert v53["XPCService"]["Override"]["com.apple.MapKit.SnapshotService"]["ActiveSoftMemoryLimit"] == 64
assert v53["App"]["Override"]["Global"]["ActiveSoftMemoryLimit"] == 4608
btd = plistlib.loads(Path(sys.argv[2]).read_bytes())
assert btd["RunAtLoad"] is False and btd["ThrottleInterval"] == 60
print("  POST-OVERLAY ALL t155-full-platform + gpu3 + Wave-2/3 Jetsam/bluetoothd ASSERTIONS PASS!")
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

echo "=== [5/7] Building nx789j-stage2-dsu-payload.bin (cmdline nxlog-id=t155fp) ==="
python3 - "$RO_BASE/tmp_test/trial-154-out/cmdline.txt" "$PACK/cmdline.txt" "{epoch_val}" <<'PYEOF'
import re, sys
from pathlib import Path
base = Path(sys.argv[1]).read_text(encoding="utf-8").strip()
epoch = sys.argv[3]
cmd = re.sub(r"\bepoch=\d+", f"epoch={{epoch}}", base)
cmd = re.sub(r"\bnxlog-id=\S+", "nxlog-id=t155fp", cmd)
assert "nxlog-id=t155fp" in cmd
assert "ml_io_unmap=1" not in cmd
assert len(cmd) + {LOADER_CMDLINE_MARGIN} <= {BOOT_LINE_MAX_EFFECTIVE}, f"cmdline too long: {{len(cmd)}} + {LOADER_CMDLINE_MARGIN} > {BOOT_LINE_MAX_EFFECTIVE}"
Path(sys.argv[2]).write_text(cmd + "\n", encoding="utf-8")
print(f"  cmdline ({{len(cmd)}} B, +{LOADER_CMDLINE_MARGIN}={{len(cmd)+{LOADER_CMDLINE_MARGIN}}}/{BOOT_LINE_MAX_EFFECTIVE} B): {{cmd}}")
PYEOF

CMDLINE="$(tr -d '\r\n' < "$PACK/cmdline.txt")"
python3 "$RO_BASE/repo/base/xnuloader/mkpayload.py" \
  -o "$PACK/nx789j-stage2-dsu-payload.bin" \
  "loader.efi=$RO_BASE/out/loader-nx789j.efi" \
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

python3 - "$PACK" "$STAGE" "$K_OUT" "$RO_BASE/out/loader-nx789j.efi" "$PRE_SENTINEL" "$POST_SENTINEL" <<'PYEOF'
import hashlib, json, sys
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
    "cam3ad_sha": sha(stage / "bin/cam3ad"),
    "cam3ad_bytes": (stage / "bin/cam3ad").stat().st_size,
    "torch26_sha": sha(stage / "lib/libredwood-torch26.dylib"),
    "torch26_bytes": (stage / "lib/libredwood-torch26.dylib").stat().st_size,
    "iris_enc_test_sha": sha(stage / "bin/iris_enc_test"),
    "iris_enc_test_bytes": (stage / "bin/iris_enc_test").stat().st_size,
    "redwood_audio_sha": sha(stage / "lib/RedwoodAudio.driver/RedwoodAudio"),
    "redwood_audio_bytes": (stage / "lib/RedwoodAudio.driver/RedwoodAudio").stat().st_size,
    "bluetool_sha": sha(stage / "bin/bluetool"),
    "bluetool_bytes": (stage / "bin/bluetool").stat().st_size,
    "redwood_gnssd_sha": sha(stage / "bin/redwood_gnssd"),
    "redwood_gnssd_bytes": (stage / "bin/redwood_gnssd").stat().st_size,
    "location_dylib_sha": sha(stage / "lib/libredwood26_location.dylib"),
    "location_dylib_bytes": (stage / "lib/libredwood26_location.dylib").stat().st_size,
    "nfcd_bridge_sha": sha(stage / "bin/redwood_nfcd_bridge"),
    "nfcd_bridge_bytes": (stage / "bin/redwood_nfcd_bridge").stat().st_size,
    "fp_dylib_sha": sha(stage / "lib/libredwood26_fp.dylib"),
    "fp_dylib_bytes": (stage / "lib/libredwood26_fp.dylib").stat().st_size,
    "inject_conf_bytes": len((stage / "etc/inject.conf").read_text(encoding="utf-8").strip()),
    "rc_has_usermanagerd_init": "/usr/libexec/usermanagerd --init" in (stage / "etc/rc").read_text(encoding="utf-8"),
    "spg3_sha": sha(stage / "fw/spectra_golden_p3.bin"),
    "spg3_bytes": (stage / "fw/spectra_golden_p3.bin").stat().st_size,
    "spg4z_sha": sha(stage / "fw/spectra_mfnr_p5.spg4.z"),
    "spg4z_bytes": (stage / "fw/spectra_mfnr_p5.spg4.z").stat().st_size,
    "avcapture_plist_sha": sha(stage / "lib/CMCaptureResources/V53/AVCaptureSession.plist"),
    "turnip_gpu3_sha": sha(stage / "lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"),
    "turnip_gpu3_bytes": (stage / "lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib").stat().st_size,
    "metal_gpu3_sha": sha(stage / "lib/RedwoodMetal.bundle/RedwoodMetal"),
    "metal_gpu3_bytes": (stage / "lib/RedwoodMetal.bundle/RedwoodMetal").stat().st_size,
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
    args = ap.parse_args(argv)

    for req in (STOCK_VENDOR_BOOT, GOLDEN_BOOT_IMG):
        if not req.is_file():
            raise FileNotFoundError(f"Missing Windows host prerequisite: {req}")

    epoch_val = int(time.time())
    rmeta = build_remote_payload(epoch_val)

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== [7/7 Windows] Streaming artifacts into {out_dir} & verifying dual-end SHA-256 ===")
    pull_map = [
        ("/root/hakios-nx789j-sysopt/pack_t155_full/nx789j-stage2-dsu-payload.bin", out_dir / "nx789j-stage2-dsu-payload.bin", rmeta["payload_sha"]),
        ("/root/hakios-nx789j-sysopt/pack_t155_full/root-t155-fp.apfs", out_dir / "root-t155-fp.apfs", rmeta["ramdisk_sha"]),
        ("/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837", out_dir / "mach.development.bcm2837", rmeta["kernel_sha"]),
        ("/root/hakios-nx789j/out/loader-nx789j.efi", out_dir / "loader-nx789j.efi", rmeta["loader_sha"]),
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
        "trial": "t155-full-platform",
        "purpose": (
            "Ultimate Full-Platform NX789J iOS 26.6.2 image: "
            "t155 N3b Native Stock Qualcomm Camera (36b7953 + 49257ac: ltm_v=1 + effective-ISO ANR/ASF + "
            "AF_SETTLE + 4x anchor + full EXIF + P0#1 shared CAMCC) + Video/Slo-Mo (f02cfd5: 4K60+2PD, "
            "1080p240/720p240, Movie OIS, Video EIS, Iris L5.2, 300s Torch) + Multi-Cam/Modes (bc0023f: "
            "4-camera Main/UW/Macro/UDC dehaze, Dual Flash Strobe, Night/Portrait/LivePhoto) + "
            "BT/Audio (d10d2af: 2060B BT + stereo/Q15 AEC/5-way/M7 earpiece + 50ms A/V sync) + "
            "USB-DRD/xHCI/NFC (542e340: default DEVICE protecting COM6/COM7 + dual NFC SN300/ST21NFC) + "
            "Bio/GNSS (382d4e2: QMI LOC + XTRA + zero-LUN5 gnssd + Goodix UFP Phase F1 default OFF) + "
            "Sysopt Wave-1/2/3 + GPU gpu3 PAC00."
        ),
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
        "cam3ad_sha": rmeta["cam3ad_sha"],
        "cam3ad_bytes": rmeta["cam3ad_bytes"],
        "torch26_sha": rmeta["torch26_sha"],
        "torch26_bytes": rmeta["torch26_bytes"],
        "iris_enc_test_sha": rmeta["iris_enc_test_sha"],
        "iris_enc_test_bytes": rmeta["iris_enc_test_bytes"],
        "redwood_audio_sha": rmeta["redwood_audio_sha"],
        "redwood_audio_bytes": rmeta["redwood_audio_bytes"],
        "bluetool_sha": rmeta["bluetool_sha"],
        "bluetool_bytes": rmeta["bluetool_bytes"],
        "redwood_gnssd_sha": rmeta["redwood_gnssd_sha"],
        "redwood_gnssd_bytes": rmeta["redwood_gnssd_bytes"],
        "location_dylib_sha": rmeta["location_dylib_sha"],
        "location_dylib_bytes": rmeta["location_dylib_bytes"],
        "nfcd_bridge_sha": rmeta["nfcd_bridge_sha"],
        "nfcd_bridge_bytes": rmeta["nfcd_bridge_bytes"],
        "fp_dylib_sha": rmeta["fp_dylib_sha"],
        "fp_dylib_bytes": rmeta["fp_dylib_bytes"],
        "inject_conf_bytes": rmeta["inject_conf_bytes"],
        "rc_has_usermanagerd_init": rmeta["rc_has_usermanagerd_init"],
        "spg3_sha": rmeta["spg3_sha"],
        "spg3_bytes": rmeta["spg3_bytes"],
        "spg4z_sha": rmeta["spg4z_sha"],
        "spg4z_bytes": rmeta["spg4z_bytes"],
        "avcapture_plist_sha": rmeta["avcapture_plist_sha"],
        "turnip_gpu3_sha": rmeta["turnip_gpu3_sha"],
        "turnip_gpu3_bytes": rmeta["turnip_gpu3_bytes"],
        "metal_gpu3_sha": rmeta["metal_gpu3_sha"],
        "metal_gpu3_bytes": rmeta["metal_gpu3_bytes"],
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
