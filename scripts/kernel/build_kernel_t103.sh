#!/bin/bash
set -euo pipefail
BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
REPO_WIN=/mnt/h/nx789j-hakios-ios26
ATH12K_OBJ="$BASE/build-ath12k-nx789j/out/ath12k.o"
USBCDC_LIB="$BASE/build-usbcdc/libNx789jUsbCdc.a"
OBJ="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

PROFILE="cam4"
SKIP_KERNEL=0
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

if [ "$SKIP_KERNEL" -eq 0 ]; then
  cp -f "$SRC/added/bsd/sys/redwood_audio.h" "$XNU/bsd/sys/redwood_audio.h"
  cp -f "$SRC/added/bsd/dev/redwood_audio.c" "$XNU/bsd/dev/redwood_audio.c"
  cp -f "$SRC/added/bsd/dev/redwood_torch.c" "$XNU/bsd/dev/redwood_torch.c"
  cp -f "$SRC/added/bsd/dev/redwood_haptic.c" "$XNU/bsd/dev/redwood_haptic.c"
  cp -f "$SRC/added/bsd/dev/redwood_speaker.c" "$XNU/bsd/dev/redwood_speaker.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_audio.c" "$XNU/bsd/dev/hakios_dada_audio.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_camera.c" "$XNU/bsd/dev/hakios_dada_camera.c"
  cp -f "$SRC/added/bsd/dev/redwood_image.c" "$XNU/bsd/dev/redwood_image.c"
  cp -f "$SRC/added/bsd/dev/hakios_nx789j_modem.c" "$XNU/bsd/dev/hakios_nx789j_modem.c"
  cp -f "$SRC/added/bsd/dev/redwood_input.c" "$XNU/bsd/dev/redwood_input.c"
  cp -f "$SRC/added/osfmk/arm64/loader_return.c" "$XNU/osfmk/arm64/loader_return.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_gpu.c" "$XNU/bsd/dev/hakios_dada_gpu.c"
  cp -f "$SRC/added/bsd/dev/hakios_nx789j_touch.c" "$XNU/bsd/dev/hakios_nx789j_touch.c"

  if ! grep -q "bsd/dev/hakios_nx789j_modem.c" "$XNU/bsd/conf/files"; then
    python3 - "$XNU/bsd/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()
needle = "bsd/dev/redwood_image.c\tstandard\n"
assert needle in txt, "redwood_image.c entry not found in bsd/conf/files"
p.write_text(txt.replace(needle, needle + "bsd/dev/hakios_nx789j_modem.c\tstandard\n", 1))
PY
  fi
  grep -n -C 1 "hakios_nx789j_modem.c" "$XNU/bsd/conf/files"

  # Build and ad-hoc sign 4-ch OBJECT_CODEC RedwoodAudio.driver (mic3-3way baseline)
  IOS_SDK="$BASE/sdk/iPhoneOS.sdk"
  xnu-clang -arch arm64e -isysroot "$IOS_SDK" -O1 -bundle \
    -I"$SRC/added/bsd/sys" -framework CoreFoundation \
    -o "$BASE/tmp_test/RedwoodAudio" \
    "$REPO_WIN/userland/audio_plugin.c"
  codesign -f -s - "$BASE/tmp_test/RedwoodAudio"
  codesign -v "$BASE/tmp_test/RedwoodAudio"
  echo "REDWOOD_AUDIO_PLUGIN_OK sha256=$(sha256sum "$BASE/tmp_test/RedwoodAudio" | awk '{print $1}')"

  rm -f \
    "$OBJ/mach.development.bcm2837" \
    "$OBJ/mach.development.bcm2837.unstripped" \
    "$OBJ/mach.development.bcm2837.unstripped.noctf" || true

  make -C "$XNU" -j"$(nproc)" \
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
    > "$BASE/xnu-build-t103.log" 2>&1

  K_BUILD="$OBJ/mach.development.bcm2837"
  test -s "$K_BUILD"
  cp -f "$K_BUILD" "$BASE/out/mach.development.bcm2837"
  echo "KERNEL_T103_OK sha256=$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"

  echo "=== Symbol check (20 required Stage 3B-1 / L3a / Audio / Mic symbols) ==="
  NM_OUT="$(/opt/unixnu-linux/CommandLineTools/usr/bin/nm "$BASE/out/mach.development.bcm2837")"
  REQUIRED_SYMS=(
    hakios_dada_camera_init
    hakios_dada_camera_quiesce
    sysctl__hw_nx789j_cam_stats
    sysctl_nx789j_cam_stats
    nx_camdev_read
    hakios_nx789j_modem_init
    hakios_nx789j_modem_quiesce
    redwood_modem_fat_open
    sysctl_nx789j_mpss_l1_stats
    sysctl__hw_nx789j_mpss_stats
    sysctl_nx789j_mpss_stats
    hakios_dada_audio_quiesce
    sysctl_nx789j_mic_stats
    redwood_speaker_init
    redwood_speaker_prepare
    redwood_speaker_audio_stats_set
    sysctl_nx789j_speaker_stats
    hakios_dada_audio_init
    redwood_audio_set_sink
    nx_amp_watcher_thread
  )
  for sym in "${REQUIRED_SYMS[@]}"; do
    line="$(printf '%s\n' "$NM_OUT" | grep -E "[[:space:]]_${sym}$" | head -n 1 || true)"
    if [ -z "$line" ]; then
      echo "MISSING_REQUIRED_SYMBOL: $sym" >&2
      exit 1
    fi
    echo "  OK: $line"
  done
else
  echo "SKIP_KERNEL=1: reusing $BASE/out/mach.development.bcm2837 sha256=$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"
fi

python3 "$REPO_WIN/scripts/pack/pack_trial103.py" --profile "$PROFILE" --skip-kernel
