#!/bin/bash
set -euo pipefail
BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
IOS_SDK="$BASE/sdk/iPhoneOS.sdk"
REPO_WIN=/mnt/h/nx789j-hakios-ios26
ATH12K_OBJ="$BASE/build-ath12k-nx789j/out/ath12k.o"
USBCDC_LIB="$BASE/build-usbcdc/libNx789jUsbCdc.a"
OBJ="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

PROFILE="cam_live"
SKIP_KERNEL=0
SKIP_LOADER=0
OUT_DIR=""
TORCH_DYLIB=""
while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    --skip-kernel)
      SKIP_KERNEL=1
      shift
      ;;
    --skip-loader)
      SKIP_LOADER=1
      shift
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --torch-dylib)
      TORCH_DYLIB="$2"
      shift 2
      ;;
    *)
      PROFILE="$1"
      shift
      ;;
  esac
done

export PATH="$BASE/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:$PATH"
export XNU_TOOLCHAIN_BIN="$BASE/host-bin /opt/unixnu-linux/CommandLineTools/usr/bin /opt/unixnu-linux/XcodeDefault.xctoolchain/usr/bin"
export UNIXNU_SDKROOT="$SDK"
export UNIXNU_SDK_VERSION="26.0"
export UNIXNU_PLATFORM_PATH="$BASE/sdk/Platforms/iPhoneOS.platform"
export PLATFORM=iPhoneOS
export HOST_CC="/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-host-cc"
export MIGCOM="/opt/unixnu-linux/CommandLineTools/usr/libexec/migcom"
export XNU_SDK_PATH="$SDK"
export LC_ALL=C

SRC="$REPO_WIN/patches/xnu-12377"

# Step A: UEFI loader-nx789j.efi (trial-112 256 KiB streaming write + slot-header SYNC barrier + IEEE CRC32 + 4-layer UFS write lock)
if [ "$SKIP_LOADER" -eq 0 ]; then
  echo "=== Building UEFI loader-nx789j.efi (trial-112 fast streaming + IEEE CRC32 + 4-layer UFS write lock) ==="
  bash "$REPO_WIN/scripts/loader/build_loader_nx789j.sh"
  LOADER_OBJ="$BASE/out/loader-nx789j.obj"
  test -s "$LOADER_OBJ"
  for sym in nx_bio_write_blocks nx_bio_flush_blocks nx_ufshc_write4k poweroff ufs_crc32; do
    llvm-nm "$LOADER_OBJ" | grep -q "[[:space:]]${sym}$" || {
      echo "MISSING_LOADER_SYMBOL: $sym" >&2
      exit 1
    }
    echo "  LOADER_SYM_OK: $sym"
  done
  CRC_IEEE_CNT="$(llvm-objdump -d "$LOADER_OBJ" | grep -Ec '\bcrc32[bhwx]\b' || true)"
  CRC_CAST_CNT="$(llvm-objdump -d "$LOADER_OBJ" | grep -Ec '\bcrc32c[bhwx]\b' || true)"
  echo "  LOADER_CRC32_CHECK: ieee=$CRC_IEEE_CNT castagnoli=$CRC_CAST_CNT"
  test "$CRC_IEEE_CNT" -gt 0
  test "$CRC_CAST_CNT" -eq 0
else
  echo "SKIP_LOADER=1: reusing $BASE/out/loader-nx789j.efi sha256=$(sha256sum "$BASE/out/loader-nx789j.efi" | awk '{print $1}')"
fi

# Step B: Rebuild & ad-hoc sign userland binaries (init_t117, var_store_t114, rtc_sync_t111, hotd_t116, bluetool_t114, libredwood26_t112.dylib)
echo "=== Building & signing userland binaries for trial-117 ==="
LIBMINI="$BASE/repo/userland/userland/libmini"
MINI_OBJ="$BASE/repo/userland/userland/obj/mini.o"
START_OBJ="$BASE/repo/userland/userland/obj/start.o"
test -f "$MINI_OBJ" && test -f "$START_OBJ"

xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
  -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
  -I"$LIBMINI" -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
  -o "$BASE/tmp_test/init_t117" \
  "$REPO_WIN/userland/init.c" "$MINI_OBJ" "$START_OBJ"
codesign -f -s - "$BASE/tmp_test/init_t117"
codesign -v "$BASE/tmp_test/init_t117"
chmod 755 "$BASE/tmp_test/init_t117"
echo "INIT_T117_OK size=$(stat -c%s "$BASE/tmp_test/init_t117") sha256=$(sha256sum "$BASE/tmp_test/init_t117" | awk '{print $1}')"

xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
  -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
  -I"$LIBMINI" -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
  -o "$BASE/tmp_test/var_store_t114" \
  "$REPO_WIN/userland/var_store.c" "$MINI_OBJ" "$START_OBJ"
codesign -f -s - "$BASE/tmp_test/var_store_t114"
codesign -v "$BASE/tmp_test/var_store_t114"
chmod 755 "$BASE/tmp_test/var_store_t114"
VS_IEEE_CNT="$(llvm-objdump -d "$BASE/tmp_test/var_store_t114" | grep -Ec '\bcrc32[bhwx]\b' || true)"
VS_CAST_CNT="$(llvm-objdump -d "$BASE/tmp_test/var_store_t114" | grep -Ec '\bcrc32c[bhwx]\b' || true)"
echo "VAR_STORE_T114_OK size=$(stat -c%s "$BASE/tmp_test/var_store_t114") ieee=$VS_IEEE_CNT castagnoli=$VS_CAST_CNT sha256=$(sha256sum "$BASE/tmp_test/var_store_t114" | awk '{print $1}')"
test "$VS_IEEE_CNT" -gt 0
test "$VS_CAST_CNT" -eq 0

xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
  -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
  -I"$LIBMINI" -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
  -o "$BASE/tmp_test/rtc_sync_t111" \
  "$REPO_WIN/userland/rtc_sync.c" "$MINI_OBJ" "$START_OBJ"
codesign -f -s - "$BASE/tmp_test/rtc_sync_t111"
codesign -v "$BASE/tmp_test/rtc_sync_t111"
chmod 755 "$BASE/tmp_test/rtc_sync_t111"
echo "RTC_SYNC_T111_OK size=$(stat -c%s "$BASE/tmp_test/rtc_sync_t111") sha256=$(sha256sum "$BASE/tmp_test/rtc_sync_t111" | awk '{print $1}')"

xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 -O2 \
  -Wall -Wextra -Werror \
  -o "$BASE/tmp_test/hotd_t116" \
  "$REPO_WIN/userland/hotd.c"
codesign -f -s - "$BASE/tmp_test/hotd_t116"
codesign -v "$BASE/tmp_test/hotd_t116"
chmod 755 "$BASE/tmp_test/hotd_t116"
echo "HOTD_T116_OK size=$(stat -c%s "$BASE/tmp_test/hotd_t116") sha256=$(sha256sum "$BASE/tmp_test/hotd_t116" | awk '{print $1}')"

xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 -Os \
  -fblocks -Wall -Wextra -Werror \
  -o "$BASE/tmp_test/bluetool_t114" \
  "$REPO_WIN/userland/bluetool_nx789j.c"
codesign -f -s - "$BASE/tmp_test/bluetool_t114"
codesign -v "$BASE/tmp_test/bluetool_t114"
chmod 755 "$BASE/tmp_test/bluetool_t114"
echo "BLUETOOL_T114_OK size=$(stat -c%s "$BASE/tmp_test/bluetool_t114") sha256=$(sha256sum "$BASE/tmp_test/bluetool_t114" | awk '{print $1}')"

python3 "$REPO_WIN/scripts/userland/build_inject26_t112.py"
codesign -v "$BASE/tmp_test/libredwood26_t112.dylib"
echo "INJECT26_T112_OK size=$(stat -c%s "$BASE/tmp_test/libredwood26_t112.dylib") sha256=$(sha256sum "$BASE/tmp_test/libredwood26_t112.dylib" | awk '{print $1}')"

python3 "$REPO_WIN/scripts/userland/build_settings_fix_t113.py"
codesign -v "$BASE/tmp_test/libredwood26_settings.dylib"
echo "SETTINGS_T113_OK size=$(stat -c%s "$BASE/tmp_test/libredwood26_settings.dylib") sha256=$(sha256sum "$BASE/tmp_test/libredwood26_settings.dylib" | awk '{print $1}')"

python3 "$REPO_WIN/scripts/userland/build_sensors_bridge_t114.py"
codesign -v "$BASE/tmp_test/libredwood26_sensors.dylib"
echo "SENSORS_T114_OK size=$(stat -c%s "$BASE/tmp_test/libredwood26_sensors.dylib") sha256=$(sha256sum "$BASE/tmp_test/libredwood26_sensors.dylib" | awk '{print $1}')"

test -s "$BASE/tmp_test/pandora_sink_t116"
codesign -v "$BASE/tmp_test/pandora_sink_t116"
echo "PANDORA_SINK_T116_OK size=$(stat -c%s "$BASE/tmp_test/pandora_sink_t116") sha256=$(sha256sum "$BASE/tmp_test/pandora_sink_t116" | awk '{print $1}')"

test -s "$BASE/tmp_test/libredwood26_poster.dylib"
codesign -v "$BASE/tmp_test/libredwood26_poster.dylib"
echo "POSTER_T116_OK size=$(stat -c%s "$BASE/tmp_test/libredwood26_poster.dylib") sha256=$(sha256sum "$BASE/tmp_test/libredwood26_poster.dylib" | awk '{print $1}')"

test -s "$BASE/tmp_test/libredwood26_location.dylib"
codesign -v "$BASE/tmp_test/libredwood26_location.dylib"
echo "LOCATION_T117_OK size=$(stat -c%s "$BASE/tmp_test/libredwood26_location.dylib") sha256=$(sha256sum "$BASE/tmp_test/libredwood26_location.dylib" | awk '{print $1}')"

if [ ! -s "$BASE/tmp_test/libredwood-tweaks.dylib" ]; then
  python3 "$REPO_WIN/scripts/userland/build_jb_t114.py"
fi
for arch in arm64 arm64e; do
  lipo "$BASE/tmp_test/libredwood-tweaks.dylib" -thin "$arch" -output "/tmp/t114_tweaks_${arch}.dylib"
  codesign -v "/tmp/t114_tweaks_${arch}.dylib"
  rm -f "/tmp/t114_tweaks_${arch}.dylib"
done
echo "TWEAKS_T114_OK size=$(stat -c%s "$BASE/tmp_test/libredwood-tweaks.dylib") sha256=$(sha256sum "$BASE/tmp_test/libredwood-tweaks.dylib" | awk '{print $1}')"

# Step C: Build XNU kernel with all 5 verified trial-114 tracks
if [ "$SKIP_KERNEL" -eq 0 ]; then
  # Existing NX789J BSD / OSFMK drivers & headers (clean base copies for patched files)
  cp -f "$SRC/added/bsd/sys/redwood_audio.h" "$XNU/bsd/sys/redwood_audio.h"
  cp -f "$SRC/added/bsd/sys/redwood_input.h" "$XNU/bsd/sys/redwood_input.h"
  cp -f "$SRC/added/bsd/dev/redwood_audio.c" "$XNU/bsd/dev/redwood_audio.c"
  cp -f "$SRC/added/bsd/dev/redwood_torch.c" "$XNU/bsd/dev/redwood_torch.c"
  cp -f "$SRC/added/bsd/dev/redwood_haptic.c" "$XNU/bsd/dev/redwood_haptic.c"
  cp -f "$SRC/added/bsd/dev/redwood_speaker.c" "$XNU/bsd/dev/redwood_speaker.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_audio.c" "$XNU/bsd/dev/hakios_dada_audio.c"
  cp -f "$SRC/added/bsd/dev/redwood_image.c" "$XNU/bsd/dev/redwood_image.c"
  cp -f "$SRC/added/bsd/dev/hakios_nx789j_modem.c" "$XNU/bsd/dev/hakios_nx789j_modem.c"
  cp -f "$SRC/added/bsd/dev/redwood_input.c" "$XNU/bsd/dev/redwood_input.c"
  cp -f "$SRC/added/bsd/dev/redwood_adsp.c" "$XNU/bsd/dev/redwood_adsp.c"
  cp -f "$SRC/added/bsd/dev/redwood_adreno.c" "$XNU/bsd/dev/redwood_adreno.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_gpu.c" "$XNU/bsd/dev/hakios_dada_gpu.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_btsk.c" "$XNU/bsd/dev/hakios_dada_btsk.c"
  cp -f "$SRC/added/osfmk/arm64/loader_return.c" "$XNU/osfmk/arm64/loader_return.c"
  cp -f "$SRC/added/osfmk/arm64/psci_smp.c" "$XNU/osfmk/arm64/psci_smp.c"
  cp -f "$SRC/added/osfmk/arm64/psci_smp.h" "$XNU/osfmk/arm64/psci_smp.h"
  cp -f "$SRC/added/bsd/dev/hakios_nx789j_touch.c" "$XNU/bsd/dev/hakios_nx789j_touch.c"

  # Stage 4 Camera + IOKit MiniM2Scaler, MiniIOSurface, MiniAppleARMBacklight, GenericARMPE
  cp -f "$SRC/added/bsd/sys/redwood_camera.h" "$XNU/bsd/sys/redwood_camera.h"
  cp -f "$SRC/added/bsd/dev/redwood_camera.c" "$XNU/bsd/dev/redwood_camera.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_camera.c" "$XNU/bsd/dev/hakios_dada_camera.c"
  cp -f "$SRC/added/iokit/Kernel/MiniIOSurface.h" "$XNU/iokit/Kernel/MiniIOSurface.h"
  cp -f "$SRC/added/iokit/Kernel/MiniIOSurface.cpp" "$XNU/iokit/Kernel/MiniIOSurface.cpp"
  cp -f "$SRC/added/iokit/Kernel/MiniM2Scaler.cpp" "$XNU/iokit/Kernel/MiniM2Scaler.cpp"
  cp -f "$SRC/added/iokit/Kernel/MiniDrivers.h" "$XNU/iokit/Kernel/MiniDrivers.h"
  cp -f "$SRC/added/iokit/Kernel/GenericARMPE.cpp" "$XNU/iokit/Kernel/GenericARMPE.cpp"
  cp -f "$SRC/added/iokit/Kernel/MiniAppleARMBacklight.cpp" "$XNU/iokit/Kernel/MiniAppleARMBacklight.cpp"

  # Trial-106..112 DPU/FB/CPU/MASTER/UFS/APFS + Step 24/27A/27B + Step 22 BT Stage 3 + Step 23 Sensors Stage 2
  cp -f "$SRC/added/bsd/dev/hakios_dada_cpu.c" "$XNU/bsd/dev/hakios_dada_cpu.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_dpu.c" "$XNU/bsd/dev/hakios_dada_dpu.c"
  cp -f "$SRC/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp" "$XNU/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
  cp -f "$SRC/added/config/MASTER.arm64.bcm2837" "$XNU/config/MASTER.arm64.bcm2837"
  cp -f "$SRC/added/bsd/dev/redwood_ufs.c" "$XNU/bsd/dev/redwood_ufs.c"
  cp -f "$SRC/added/bsd/miscfs/apfs/apfs_vfsops.c" "$XNU/bsd/miscfs/apfs/apfs_vfsops.c"
  cp -f "$SRC/added/bsd/dev/redwood_rtc.c" "$XNU/bsd/dev/redwood_rtc.c"
  cp -f "$SRC/added/bsd/dev/redwood_buttons.c" "$XNU/bsd/dev/redwood_buttons.c"
  cp -f "$SRC/added/bsd/dev/redwood_rm_fan.c" "$XNU/bsd/dev/redwood_rm_fan.c"
  cp -f "$SRC/added/bsd/dev/redwood_bt.h" "$XNU/bsd/dev/redwood_bt.h"
  cp -f "$SRC/added/bsd/dev/redwood_bt.c" "$XNU/bsd/dev/redwood_bt.c"
  cp -f "$SRC/added/bsd/dev/redwood_sensors.h" "$XNU/bsd/dev/redwood_sensors.h"
  cp -f "$SRC/added/bsd/dev/redwood_sensors.c" "$XNU/bsd/dev/redwood_sensors.c"
  # Trial-116 Track 3 (USB-C telemetry), Track 4 (GPS Stage 1), Track 5 (UFS /dev/ufs_var + GPU P6)
  cp -f "$SRC/added/bsd/dev/redwood_battery.c" "$XNU/bsd/dev/redwood_battery.c"
  cp -f "$SRC/added/iokit/Kernel/RedwoodBattery.cpp" "$XNU/iokit/Kernel/RedwoodBattery.cpp"
  cp -f "$SRC/added/bsd/dev/redwood_gps.h" "$XNU/bsd/dev/redwood_gps.h"
  cp -f "$SRC/added/bsd/dev/redwood_gps.c" "$XNU/bsd/dev/redwood_gps.c"
  cp -f "$SRC/added/bsd/dev/redwood_ufshc.h" "$XNU/bsd/dev/redwood_ufshc.h"
  cp -f "$SRC/added/bsd/dev/redwood_ufshc.c" "$XNU/bsd/dev/redwood_ufshc.c"
  # Baseband M0/M1/M3/M4: EFS write gate + RAM shadow, MPSS TFTP, M3 bridge, IPA v5.5
  cp -f "$SRC/added/bsd/sys/hakios_bb_efs.h" "$XNU/bsd/sys/hakios_bb_efs.h"
  cp -f "$SRC/added/bsd/dev/hakios_bb_efs.c" "$XNU/bsd/dev/hakios_bb_efs.c"
  cp -f "$SRC/added/bsd/sys/hakios_nx789j_tftp.h" "$XNU/bsd/sys/hakios_nx789j_tftp.h"
  cp -f "$SRC/added/bsd/dev/hakios_nx789j_tftp.c" "$XNU/bsd/dev/hakios_nx789j_tftp.c"
  cp -f "$SRC/added/bsd/sys/hakios_bb_bridge.h" "$XNU/bsd/sys/hakios_bb_bridge.h"
  cp -f "$SRC/added/bsd/dev/hakios_bb_qmux.c" "$XNU/bsd/dev/hakios_bb_qmux.c"
  cp -f "$SRC/added/iokit/Kernel/HakiosBaseband.cpp" "$XNU/iokit/Kernel/HakiosBaseband.cpp"
  cp -f "$SRC/added/bsd/sys/hakios_ipa_v55.h" "$XNU/bsd/sys/hakios_ipa_v55.h"
  cp -f "$SRC/added/bsd/dev/hakios_ipa_v55.c" "$XNU/bsd/dev/hakios_ipa_v55.c"
  cp -f "$SRC/added/iokit/Kernel/RedwoodGPU.cpp" "$XNU/iokit/Kernel/RedwoodGPU.cpp"
  # Trial-117 Track 1 (MiniIOHIDResource) + Track 3 (Apple hfs-715.120.4 builtin HFSX+Journal)
  cp -f "$SRC/added/iokit/Kernel/MiniIOHIDResource.h" "$XNU/iokit/Kernel/MiniIOHIDResource.h"
  cp -f "$SRC/added/iokit/Kernel/MiniIOHIDResource.cpp" "$XNU/iokit/Kernel/MiniIOHIDResource.cpp"
  rm -rf "$XNU/bsd/hfs"
  cp -a "$SRC/added/bsd/hfs" "$XNU/bsd/hfs"

  # Idempotently apply base + T111/T112 shutdown patches (all --fuzz=0)
  for pfile in \
    sched-jetsam-t106.patch \
    varstore-shutdown-t107.patch \
    native-union-root-checkdirs.patch \
    shutdown-poweroff-t109.patch \
    pm-quiesce-timeout-t109.patch \
    shutdown-fast-t111.patch \
    shutdown-fast-t112.patch; do
    if [ "$pfile" = "varstore-shutdown-t107.patch" ] && grep -q "redwood_var_save_on_return" "$XNU/bsd/kern/kern_shutdown.c"; then
      echo "$pfile already applied (present in kern_shutdown.c)"
    elif [ "$pfile" = "shutdown-poweroff-t109.patch" ] && grep -q "reboot_kernel enter howto" "$XNU/bsd/kern/kern_shutdown.c"; then
      echo "$pfile already applied (present in kern_shutdown.c)"
    elif [ "$pfile" = "pm-quiesce-timeout-t109.patch" ] && grep -q "PM quiesce timed out after" "$XNU/iokit/Kernel/IOPMrootDomain.cpp"; then
      echo "$pfile already applied (present in IOPMrootDomain.cpp)"
    elif [ "$pfile" = "shutdown-fast-t111.patch" ] && grep -q "hakios_dada_panel_shutdown_blank" "$XNU/bsd/kern/kern_shutdown.c"; then
      echo "$pfile already superseded by shutdown-fast-t112.patch"
    elif patch -R -p1 --dry-run -s -d "$XNU" -i "$SRC/$pfile" >/dev/null 2>&1; then
      echo "$pfile already applied"
    else
      patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/$pfile"
    fi
  done

  # Track 2 (Step 32 JB): pure arm64 PAC exception fix (idempotent --fuzz=0)
  if grep -q "srp_sign_ptrs" "$XNU/osfmk/vm/vm_shared_region_pager.c"; then
    echo "jb-t114.patch already applied (srp_sign_ptrs present in vm_shared_region_pager.c)"
  else
    patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/jb-t114.patch"
  fi

  # Track 4 (Step 23): sensors-hook-t111.patch + sensors-stage2-t112.patch on freshly copied redwood_adsp.c + MiniAppleARMBacklight.cpp
  patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/sensors-hook-t111.patch"
  patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/sensors-stage2-t112.patch"

  # Track 4 (Step 25 GPS Stage 1): gps-hook-t116.patch on freshly copied hakios_nx789j_modem.c
  patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/gps-hook-t116.patch"

  # Track 1 (MiniIOHIDResource): apply freshly copied GenericARMPE.cpp + MiniDrivers.h hunks always, iokit/conf/files idempotently
  python3 - "$SRC/hid-resource-t117.patch" /tmp/t117_hid_fresh.patch /tmp/t117_hid_conf.patch <<'PY'
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines(keepends=True)
fresh, conf, cur, cur_file = [], [], [], None
def flush():
    if not cur:
        return
    if cur_file == "iokit/conf/files":
        conf.extend(cur)
    else:
        fresh.extend(cur)
for ln in lines:
    if ln.startswith("diff --git "):
        flush()
        cur = [ln]
        cur_file = None
    else:
        cur.append(ln)
        if cur_file is None and ln.startswith("--- a/"):
            cur_file = ln[6:].strip().split("\t", 1)[0]
flush()
assert fresh and conf, "failed splitting hid-resource-t117.patch"
Path(sys.argv[2]).write_text("".join(fresh))
Path(sys.argv[3]).write_text("".join(conf))
PY
  patch -p1 --fuzz=0 -d "$XNU" -i /tmp/t117_hid_fresh.patch
  if grep -q "iokit/Kernel/MiniIOHIDResource.cpp" "$XNU/iokit/conf/files"; then
    echo "hid-resource-t117.patch (iokit/conf/files) already applied"
  else
    patch -p1 --fuzz=0 -d "$XNU" -i /tmp/t117_hid_conf.patch
  fi

  # Track 3 (HFSX+Journal S2): apply hfs-t117.patch idempotently (bsd/vfs/vfs_conf.c + bsd/conf/files)
  if grep -q "hfs_vfsops" "$XNU/bsd/vfs/vfs_conf.c" && grep -q "bsd/hfs/hfs_vfsops.c" "$XNU/bsd/conf/files"; then
    echo "hfs-t117.patch already applied"
  else
    patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/hfs-t117.patch"
  fi
  # Force XNU config regeneration so new bsd/hfs/*.c and MiniIOHIDResource.cpp are compiled & linked
  touch "$XNU/bsd/conf/files" "$XNU/iokit/conf/files"
  rm -f "$OBJ/bsd/DEVELOPMENT/Makefile" "$OBJ/iokit/DEVELOPMENT/Makefile" || true

  # Track 1 (Step 22 BT Stage 3): apply kern_exec.c hunk of bt-stage3-t112.patch idempotently (hakios_dada_btsk.c already copied from added/)
  if grep -q "redwood_bt_stage3_enabled" "$XNU/bsd/kern/kern_exec.c"; then
    echo "bt-stage3-t112.patch (kern_exec.c) already applied"
  else
    python3 - "$SRC/bt-stage3-t112.patch" /tmp/t112_bt_exec.patch <<'PY'
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines(keepends=True)
out = []
keep = False
for ln in lines:
    if ln.startswith("--- a/"):
        keep = (ln.strip() == "--- a/bsd/kern/kern_exec.c")
    if keep:
        out.append(ln)
assert out, "kern_exec.c hunk not found in bt-stage3-t112.patch"
Path(sys.argv[2]).write_text("".join(out))
PY
    patch -p1 --fuzz=0 -d "$XNU" -i /tmp/t112_bt_exec.patch
  fi

  # Track 3 + Track 1 hooks on freshly copied redwood_input.h & redwood_input.c (exact --fuzz=0)
  python3 - "$SRC/periph-t111-hooks.patch" /tmp/t112_periph_input.patch <<'PY'
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines(keepends=True)
out, cur, cur_file = [], [], None
keep = {"bsd/dev/redwood_input.c", "bsd/sys/redwood_input.h"}
def flush():
    if cur and cur_file in keep:
        out.extend(cur)
for ln in lines:
    if ln.startswith("diff -") or (ln.startswith("--- a/") and (not cur or not cur[-1].startswith("diff -"))):
        flush()
        cur = [ln]
        cur_file = ln[6:].strip().split("\t", 1)[0] if ln.startswith("--- a/") else None
    else:
        cur.append(ln)
        if cur_file is None and ln.startswith("--- a/"):
            cur_file = ln[6:].strip().split("\t", 1)[0]
flush()
assert out, "input hooks not found in periph-t111-hooks.patch"
Path(sys.argv[2]).write_text("".join(out))
PY
  patch -p1 --fuzz=0 -d "$XNU" -i /tmp/t112_periph_input.patch

  # Append redwood_bt_init() into bsd/dev/redwood_input.c right after redwood_rm_fan_init()
  python3 - "$XNU/bsd/dev/redwood_input.c" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()
if "redwood_bt_init();" not in txt:
    needle = "\tredwood_rm_fan_init();                 /* Step 27B: NX789J active cooling fan (default OFF at boot) */\n"
    assert needle in txt, "redwood_rm_fan_init() line not found in bsd/dev/redwood_input.c"
    ins = (
        "\t{\n"
        "\t\textern void redwood_bt_init(void);\n"
        "\n"
        "\t\tredwood_bt_init();             /* Step 22 QCC2072 BT Stage 2+3 (auto post-Wi-Fi; hw.nx789j_bt_ctl) */\n"
        "\t}\n"
    )
    p.write_text(txt.replace(needle, needle + ins, 1))
PY

  # Preserve all T111 fan + BT stop/quiesce hooks on freshly copied T112 osfmk/arm64/loader_return.c
  python3 - "$XNU/osfmk/arm64/loader_return.c" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()

replacements = [
    (
        "extern void redwood_torch_quiesce(void);\n",
        "extern void redwood_torch_quiesce(void);\nextern void redwood_rm_fan_quiesce(void);\n",
        "extern void redwood_rm_fan_quiesce(void);",
    ),
    (
        "extern void hakios_nx789j_modem_quiesce(void);\n",
        "extern void hakios_nx789j_modem_quiesce(void);\nextern void redwood_bt_stop(void);\nextern void redwood_bt_quiesce(void);\n",
        "extern void redwood_bt_stop(void);",
    ),
    (
        "\tredwood_torch_quiesce();        /* the flashlight off, if it was lit */\n",
        "\tredwood_torch_quiesce();        /* the flashlight off, if it was lit */\n\tredwood_rm_fan_quiesce();       /* the cooling fan off, if it was spinning */\n",
        "\tredwood_rm_fan_quiesce();       /* the cooling fan off, if it was spinning */",
    ),
    (
        "\thakios_nx789j_modem_quiesce();  /* SM8750 MPSS PAS shutdown if mpss_probe=2/3 was active */\n",
        "\thakios_nx789j_modem_quiesce();  /* SM8750 MPSS PAS shutdown if mpss_probe=2/3 was active */\n\tredwood_bt_quiesce();           /* SM8750 QCC2072 BT_EN low only (never touches s7i) */\n",
        "\tredwood_bt_quiesce();           /* SM8750 QCC2072 BT_EN low only (never touches s7i) */",
    ),
    (
        "\t\tredwood_wifi_stop();\n\t\tredwood_adsp_stop();\n\t\tredwood_torch_quiesce();\n",
        "\t\tredwood_bt_stop();\n\t\tredwood_wifi_stop();\n\t\tredwood_adsp_stop();\n\t\tredwood_torch_quiesce();\n\t\tredwood_rm_fan_quiesce();\n",
        "\t\tredwood_bt_stop();\n\t\tredwood_wifi_stop();",
    ),
    (
        "\t\tredwood_torch_quiesce();\n\t\tredwood_camera_quiesce();\n",
        "\t\tredwood_torch_quiesce();\n\t\tredwood_rm_fan_quiesce();\n\t\tredwood_camera_quiesce();\n",
        "\t\tredwood_rm_fan_quiesce();\n\t\tredwood_camera_quiesce();",
    ),
    (
        "\t\thakios_nx789j_modem_quiesce();\n\t\t(void)psci_smp_system_off();\n",
        "\t\thakios_nx789j_modem_quiesce();\n\t\tredwood_bt_quiesce();\n\t\t(void)psci_smp_system_off();\n",
        "\t\tredwood_bt_quiesce();\n\t\t(void)psci_smp_system_off();",
    ),
    (
        "\t\tredwood_adreno_stop();          /* a GPU kept for the system is given back while there is a thread to wait in */\n\t\tredwood_wifi_stop();",
        "\t\tredwood_adreno_stop();          /* a GPU kept for the system is given back while there is a thread to wait in */\n\t\tredwood_bt_stop();              /* QCC2072 BT off before Wi-Fi stop (BT_EN low only, s7i untouched) */\n\t\tredwood_wifi_stop();",
        "QCC2072 BT off before Wi-Fi stop",
    ),
]
for old, new, sentinel in replacements:
    if sentinel not in txt:
        assert old in txt, f"loader_return.c anchor not found: {old!r}"
        assert txt.count(old) == 1, f"loader_return.c anchor ambiguous: {old!r}"
        txt = txt.replace(old, new, 1)
p.write_text(txt)
PY

  echo "=== Verify key T112 kernel hook lines ==="
  grep -n "hakios_dada_panel_shutdown_blank" "$XNU/bsd/kern/kern_shutdown.c"
  grep -n "PM quiesce timed out after 50ms" "$XNU/iokit/Kernel/IOPMrootDomain.cpp"
  grep -n "redwood_bt_stop\|redwood_bt_quiesce\|redwood_rm_fan_quiesce\|redwood_adreno_stop_for" "$XNU/osfmk/arm64/loader_return.c"
  grep -n "CHANNEL_FASTRPC\|redwood_adsp_fastrpc_is_open" "$XNU/bsd/dev/redwood_adsp.c" | head -n 6
  grep -n "redwood_bt_stage3_enabled" "$XNU/bsd/kern/kern_exec.c"
  grep -n "srp_sign_ptrs" "$XNU/osfmk/vm/vm_shared_region_pager.c" | head -n 4
  grep -n "DISABLE_USER_JOP" "$XNU/osfmk/arm64/locore.s" | head -n 4
  grep -n "CONFIG_TASK_MAX" "$XNU/config/MASTER" "$XNU/config/MASTER.arm64.bcm2837"

  # Sync bsd/conf/files (modem, rtc, rm_fan, bt, sensors — all idempotent)
  python3 - "$XNU/bsd/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()
ordered = [
    ("bsd/dev/redwood_image.c\tstandard\n", "bsd/dev/hakios_nx789j_modem.c\tstandard\n"),
    ("bsd/dev/hakios_nx789j_modem.c\tstandard\n", "bsd/dev/redwood_rtc.c\tstandard\n"),
    ("bsd/dev/redwood_rtc.c\tstandard\n", "bsd/dev/redwood_rm_fan.c\tstandard\n"),
    ("bsd/dev/redwood_rm_fan.c\tstandard\n", "bsd/dev/redwood_bt.c\tstandard\n"),
    ("bsd/dev/redwood_bt.c\tstandard\n", "bsd/dev/redwood_sensors.c\tstandard\n"),
    ("bsd/dev/redwood_sensors.c\tstandard\n", "bsd/dev/redwood_gps.c\tstandard\n"),
]
for anchor, entry in ordered:
    if entry not in txt:
        assert anchor in txt, f"anchor not found in bsd/conf/files: {anchor!r}"
        txt = txt.replace(anchor, anchor + entry, 1)
p.write_text(txt)
PY

  # Sync iokit/conf/files (MiniM2Scaler.cpp)
  if ! grep -q "iokit/Kernel/MiniM2Scaler.cpp" "$XNU/iokit/conf/files"; then
    python3 - "$XNU/iokit/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()
needle = "iokit/Kernel/MiniIOSurface.cpp\t\t\toptional iokitcpp\n"
assert needle in txt, "MiniIOSurface.cpp entry not found in iokit/conf/files"
p.write_text(txt.replace(needle, needle + "iokit/Kernel/MiniM2Scaler.cpp\t\t\toptional iokitcpp\n", 1))
PY
  fi

  # Sync bsd/kern/kern_exec.c (exec_inject_conf[2048])
  if ! grep -q "static char exec_inject_conf\[2048\];" "$XNU/bsd/kern/kern_exec.c"; then
    python3 - "$XNU/bsd/kern/kern_exec.c" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()
old = "static char exec_inject_conf[1024];"
new = "static char exec_inject_conf[2048];"
assert old in txt, "exec_inject_conf[1024] not found in bsd/kern/kern_exec.c"
p.write_text(txt.replace(old, new, 1))
PY
  fi

  # Rebuild & sign 4-ch OBJECT_CODEC RedwoodAudio plugin
  xnu-clang -arch arm64e -isysroot "$IOS_SDK" -O1 -bundle \
    -I"$SRC/added/bsd/sys" -framework CoreFoundation \
    -o "$BASE/tmp_test/RedwoodAudio" \
    "$REPO_WIN/userland/audio_plugin.c"
  codesign -f -s - "$BASE/tmp_test/RedwoodAudio"
  codesign -v "$BASE/tmp_test/RedwoodAudio"
  echo "REDWOOD_AUDIO_PLUGIN_OK sha256=$(sha256sum "$BASE/tmp_test/RedwoodAudio" | awk '{print $1}')"

  # Verify all userland artifacts exist and pass codesign
  TORCH_CHECK="${TORCH_DYLIB:-$BASE/tmp_test/libredwood-torch26.dylib}"
  for bin in \
    "$BASE/tmp_test/init_t117" \
    "$BASE/tmp_test/var_store_t114" \
    "$BASE/tmp_test/rtc_sync_t111" \
    "$BASE/tmp_test/hotd_t116" \
    "$BASE/tmp_test/bluetool_t114" \
    "$BASE/tmp_test/libredwood26_t112.dylib" \
    "$BASE/tmp_test/libredwood26_settings.dylib" \
    "$BASE/tmp_test/libredwood26_sensors.dylib" \
    "$TORCH_CHECK" \
    "$BASE/tmp_test/camera_avtest_stage4"; do
    test -s "$bin"
    codesign -v "$bin"
  done
  test -s "$BASE/tmp_test/libredwood-tweaks.dylib"
  test -d "$BASE/tmp_test/CMCaptureResources/V53"

  rm -f \
    "$OBJ/mach.development.bcm2837" \
    "$OBJ/mach.development.bcm2837.unstripped" \
    "$OBJ/mach.development.bcm2837.unstripped.noctf" || true

  make -C "$XNU" -j4 \
    REDWOOD_OBJECTS="$ATH12K_OBJ -Wl,-force_load,$USBCDC_LIB" \
    SDKROOT="$SDK" \
    SDKROOT_RESOLVED="$SDK" \
    ARCH_CONFIGS=ARM64 \
    MACHINE_CONFIGS=BCM2837 \
    KERNEL_CONFIGS=DEVELOPMENT \
    ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e \
    RC_DARWIN_KERNEL_VERSION=12377.121.6 \
    TIGHTBEAMC=tightbeamc-not-supported \
    BUILD_WERROR=0 \
    BUILD_LTO=0 \
    DO_CTFMERGE=0 \
    BUILD_DSYM=0 \
    HOST_CC="$HOST_CC" \
    HOST_OS_VERSION=15.0 \
    MEMORY_SIZE="$(awk '/MemTotal/{printf "%d", $2*1024}' /proc/meminfo)" \
    SYSCTL_HW_PHYSICALCPU="$(nproc)" \
    SYSCTL_HW_LOGICALCPU="$(nproc)" \
    LD_KERNEL_LIBS="$SDK/usr/local/lib/kernel/libcc_kext.a" \
    LOGCOLORS=n \
    > "$BASE/xnu-build-t117.log" 2>&1

  K_BUILD="$OBJ/mach.development.bcm2837"
  test -s "$K_BUILD"
  cp -f "$K_BUILD" "$BASE/out/mach.development.bcm2837"
  echo "KERNEL_T117_OK size=$(stat -c%s "$BASE/out/mach.development.bcm2837") sha256=$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"

  echo "=== Verify CONFIG_TASK_MAX=1024 / CONFIG_THREAD_MAX=3072 ==="
  grep -q 'CONFIG_TASK_MAX="1024"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  grep -q 'CONFIG_THREAD_MAX="3072"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  ! grep -q 'CONFIG_TASK_MAX="512"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  ! grep -q 'CONFIG_THREAD_MAX="1536"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  echo "  OK: CONFIG_TASK_MAX=1024, CONFIG_THREAD_MAX=3072 (no duplicates)"

  echo "=== Symbol check (Trial-106..111 baseline + all 5 Trial-114 tracks) ==="
  NM_OUT="$(/opt/unixnu-linux/CommandLineTools/usr/bin/nm "$BASE/out/mach.development.bcm2837")"
  REQUIRED_C_SYMS=(
    hakios_dada_camera_init
    hakios_dada_camera_quiesce
    sysctl__hw_nx789j_cam_stats
    hakios_nx789j_modem_init
    hakios_dada_audio_quiesce
    redwood_speaker_init
    hakios_dada_scanout_pending
    hakios_dada_scanout_buffer
    hakios_dada_scanout_end
    hakios_dada_panel_power
    hakios_dada_panel_blank_dbv
    hakios_dada_panel_poweroff
    hakios_dada_panel_is_off
    hakios_dada_panel_is_shutting_down
    hakios_dada_panel_register_fb
    hakios_dada_panel_shutdown_blank
    sysctl__hw_nx789j_panel_power
    sysctl__hw_nx789j_shutdown_blank
    redwood_adreno_stop_for
    dada_gpu_stop_for
    MiniIOMobileFramebufferEnd
    MiniIOMobileFramebufferPowerOff
    MiniAppleARMBacklightSetAutoMillinits
    loader_return_for
    psci_smp_system_off
    redwood_ufs_init
    redwood_ufs_close
    redwood_var_save_on_return
    sysctl__kern_redwood_var_save
    sysctl__kern_redwood_var_busy
    sysctl__kern_redwood_ufs_writes
    redwood_rtc_init
    redwood_rtc_read_sec
    sysctl__hw_nx789j_rtc_sec
    sysctl__hw_nx789j_rtc_stats
    sysctl__hw_nx789j_bt_probe
    sysctl__hw_nx789j_rm_stats
    sysctl__hw_nx789j_slider_stats
    sysctl__hw_nx789j_slider_event
    sysctl__hw_nx789j_slider_test
    sysctl__hw_nx789j_slider_haptic
    sysctl__hw_nx789j_slider_invert
    redwood_rm_fan_init
    redwood_rm_fan_quiesce
    sysctl__hw_nx789j_fan_duty
    sysctl__hw_nx789j_fan_stats
    sysctl__hw_nx789j_fan_invert
    redwood_adsp_fastrpc_is_open
    redwood_adsp_fastrpc_send
    redwood_adsp_fastrpc_set_rx
    redwood_sensors_adsp_up
    redwood_sensors_adsp_down
    redwood_sensors_quiesce
    redwood_sensors_service_event
    sysctl__hw_nx789j_sensor_stats
    sysctl__hw_nx789j_sensor_enable
    sysctl__hw_nx789j_sensor_accel_hz
    sysctl__hw_nx789j_sensor_orient_test
    redwood_bt_init
    redwood_bt_stop
    redwood_bt_quiesce
    redwood_bt_stage3_enabled
    redwood_bt_sk_active
    redwood_bt_sk_put
    redwood_bt_sk_take
    hakios_btsk_start
    hakios_btsk_uuid
    hakios_btsk_kick
    sysctl__hw_nx789j_bt_ctl
    sysctl__hw_nx789j_bt_stats
    sysctl__hw_nx789j_usbc_stats
    sysctl__hw_nx789j_gps_probe
    ufshc_set_write_window
    ufshc_write
    ufshc_sync
    sysctl__kern_redwood_ufs_var_ready
    sysctl__kern_redwood_ufs_native_write_armed
    sysctl__hw_nx789j_bt_nvm
    MiniAppleARMBacklightGetManualSeq
    MiniAppleARMBacklightGetCurrentDBV
    MiniAppleARMBacklightSetAutoMillinitsEx
    hfs_vfsops
    journal_open
    journal_close
    sysctl__vfs_generic_hfs
  )
  for sym in "${REQUIRED_C_SYMS[@]}"; do
    line="$(printf '%s\n' "$NM_OUT" | grep -E "[[:space:]]_${sym}$" | head -n 1 || true)"
    if [ -z "$line" ]; then
      echo "MISSING_REQUIRED_SYMBOL: $sym" >&2
      exit 1
    fi
    echo "  OK: $line"
  done

  REQUIRED_CXX_SYMS=(
    MiniM2ScalerStart
    MiniIOSurfaceWaitSharedEvent
    MiniIOSurfaceSignalSharedEvent
    "GenericARMPE.*haltRestart"
    "MiniIOHIDResourceStart"
    "13IOHIDResource5startEP9IOService"
  )
  for sym in "${REQUIRED_CXX_SYMS[@]}"; do
    line="$(printf '%s\n' "$NM_OUT" | grep -E "[[:space:]]__Z.*${sym}" | head -n 1 || true)"
    if [ -z "$line" ]; then
      echo "MISSING_REQUIRED_CXX_SYMBOL: $sym" >&2
      exit 1
    fi
    echo "  OK: $line"
  done
else
  echo "SKIP_KERNEL=1: reusing $BASE/out/mach.development.bcm2837 sha256=$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"
fi

PACK_ARGS=(
  --profile "$PROFILE"
  --skip-kernel
  --loader-bin "$BASE/out/loader-nx789j.efi"
  --init-bin "$BASE/tmp_test/init_t117"
  --var-store-bin "$BASE/tmp_test/var_store_t114"
  --rtc-sync-bin "$BASE/tmp_test/rtc_sync_t111"
  --hotd-bin "$BASE/tmp_test/hotd_t116"
  --bluetool-bin "$BASE/tmp_test/bluetool_t114"
  --inject-t112-dylib "$BASE/tmp_test/libredwood26_t112.dylib"
  --settings-dylib "$BASE/tmp_test/libredwood26_settings.dylib"
  --sensors-dylib "$BASE/tmp_test/libredwood26_sensors.dylib"
  --tweaks-dylib "$BASE/tmp_test/libredwood-tweaks.dylib"
  --pandora-sink-bin "$BASE/tmp_test/pandora_sink_t116"
  --poster-dylib "$BASE/tmp_test/libredwood26_poster.dylib"
  --location-dylib "$BASE/tmp_test/libredwood26_location.dylib"
)
if [ -n "$OUT_DIR" ]; then
  PACK_ARGS+=(--out-dir "$OUT_DIR")
fi
if [ -n "$TORCH_DYLIB" ]; then
  PACK_ARGS+=(--torch-dylib "$TORCH_DYLIB")
fi

python3 "$REPO_WIN/scripts/pack/pack_trial117.py" "${PACK_ARGS[@]}"
