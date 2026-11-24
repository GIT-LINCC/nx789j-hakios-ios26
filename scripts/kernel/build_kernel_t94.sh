#!/bin/bash
set -euo pipefail
BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
REPO_WIN=/mnt/h/nx789j-hakios-ios26
ATH12K_OBJ="$BASE/build-ath12k-nx789j/out/ath12k.o"
USBCDC_LIB="$BASE/build-usbcdc/libNx789jUsbCdc.a"
OBJ="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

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
cp -f "$SRC/added/bsd/dev/hakios_dada_dpu.c" "$XNU/bsd/dev/hakios_dada_dpu.c"
cp -f "$SRC/added/iokit/Kernel/MiniAppleARMBacklight.cpp" "$XNU/iokit/Kernel/MiniAppleARMBacklight.cpp"
cp -f "$SRC/added/iokit/Kernel/MiniDrivers.h" "$XNU/iokit/Kernel/MiniDrivers.h"
cp -f "$SRC/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp" "$XNU/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
cp -f "$SRC/added/iokit/Kernel/GenericARMPE.cpp" "$XNU/iokit/Kernel/GenericARMPE.cpp"

if ! grep -q "MiniAppleARMBacklight.cpp" "$XNU/iokit/conf/files"; then
  patch -d "$XNU" -p1 < "$SRC/backlight-iokit-files-t94.patch"
  rm -f "$OBJ/iokit/Makefile"
fi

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
  > "$BASE/xnu-build-t94.log" 2>&1

K_BUILD="$OBJ/mach.development.bcm2837"
test -s "$K_BUILD"
cp -f "$K_BUILD" "$BASE/out/mach.development.bcm2837"
echo "KERNEL_T94_OK sha256=$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"

echo "=== Symbol check ==="
/opt/unixnu-linux/CommandLineTools/usr/bin/nm "$BASE/out/mach.development.bcm2837" \
  | grep -E "MiniAppleARMBacklightStart|MiniAppleARMBacklightFramebufferProperties|hakios_dada_panel_set_brightness|sysctl_nx789j_bl" \
  | head -n 15

python3 "$REPO_WIN/scripts/pack/pack_trial94.py"
