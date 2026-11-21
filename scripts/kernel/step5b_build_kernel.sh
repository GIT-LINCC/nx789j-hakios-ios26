#!/bin/bash
set -u

BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
OUT="$BASE/out"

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

mkdir -p "$OUT"

chmod +x "$BASE/host-bin/iig" "$BASE/host-bin/clang"
echo "=== Verifying host-bin/iig wrapper on OSObject.iig ==="
"$BASE/host-bin/iig" \
  --def "$XNU/iokit/DriverKit/OSObject.iig" \
  --header "$BASE/tmp_test/iig_smoke/OSObject.h" \
  --impl "$BASE/tmp_test/iig_smoke/OSObject.iig.cpp" \
  --framework-name DriverKit -- \
  -I"$XNU/iokit" -I"$XNU/osfmk" -I"$XNU/bsd" -I"$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd" \
  -I"$XNU/EXTERNAL_HEADERS" -isysroot "$SDK" -x c++ -std=gnu++2b -arch arm64e \
  -D__IIG=1 -DDRIVERKIT_PRIVATE=1 -DPRIVATE_WIFI_ONLY=1
wc -l "$BASE/tmp_test/iig_smoke/OSObject.h" "$BASE/tmp_test/iig_smoke/OSObject.iig.cpp"

echo "=== Building xnu-12377.121.6 mach.development.bcm2837 (arm64e) ==="
rm -f "$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"*
make -C "$XNU" -j"$(nproc)" -k \
  REDWOOD_OBJECTS="/root/hakios-nx789j/repo/base/xnu-deps/build/ath12k/out/ath12k.o" \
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
  > "$BASE/xnu-build.log" 2>&1
rc=$?
echo "make exit status: $rc"

K="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
if [ ! -s "$K" ]; then
  echo "ERROR: $K was not produced!"
  echo "=== Last 120 lines of xnu-build.log ==="
  tail -n 120 "$BASE/xnu-build.log"
  exit 1
fi

cp -f "$K" "$OUT/mach.development.bcm2837"
ls -la "$OUT/mach.development.bcm2837"
sha256sum "$OUT/mach.development.bcm2837"
echo "KERNEL_FILE_BUILT_OK"
