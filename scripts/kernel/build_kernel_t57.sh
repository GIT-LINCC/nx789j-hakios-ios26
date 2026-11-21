#!/bin/bash
set -euo pipefail

python3 /mnt/c/Users/lcc/.gemini/antigravity/brain/34bd6f1f-2b8e-4e03-894c-00c5059df811/scratch/apply_kernel_hot_t57.py
python3 /mnt/c/Users/lcc/.gemini/antigravity/brain/34bd6f1f-2b8e-4e03-894c-00c5059df811/scratch/build_usbcdc_12377.py

BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
OUT="$BASE/out"
STAGE=/mnt/l/hakios-artifacts/nx789j/stage2/trial-57-staging
mkdir -p "$STAGE"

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

rm -rf "$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_usb_data.o" \
       "$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"*

set +e
make -C "$XNU" -j"$(nproc)" -k \
  REDWOOD_OBJECTS="/root/hakios-nx789j/repo/base/xnu-deps/build/ath12k/out/ath12k.o -Wl,-force_load,/root/hakios-nx789j/build-usbcdc/libNx789jUsbCdc.a" \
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
  > "$BASE/xnu-build-t57.log" 2>&1
rc=$?
set -e
echo "make exit status: $rc"

K="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
if [ ! -s "$K" ] || [ "$rc" -ne 0 ]; then
  echo "ERROR: make failed (rc=$rc)"
  tail -n 100 "$BASE/xnu-build-t57.log"
  exit 1
fi

cp -f "$K" "$OUT/mach.development.bcm2837"
cp -f "$K" "$STAGE/mach.development.bcm2837"
sha256sum "$OUT/mach.development.bcm2837"

NM=/opt/unixnu-linux/CommandLineTools/usr/bin/nm
for sym in _redwood_usb_data_init _qcom_usb_data_read _qcom_usb_data_write _qcom_usb_wake_worker _dwc3_data_read _dwc3_data_write; do
  hit="$("$NM" "$OUT/mach.development.bcm2837" | grep -w "$sym" || true)"
  echo "  $sym -> $hit"
  if [ -z "$hit" ]; then
    echo "MISSING SYMBOL: $sym"
    exit 1
  fi
done
echo "=== diagnostics on modified files ==="
grep -E "redwood_usb_data|bsd_init" "$BASE/xnu-build-t57.log" | grep -iE "error|warning" || echo "none"
echo "XNU_T57_BUILD_OK"
