#!/bin/bash
set -euo pipefail
BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
NM=/opt/unixnu-linux/CommandLineTools/usr/bin/nm
OTOOL=/opt/unixnu-linux/CommandLineTools/usr/bin/otool
CODESIGN=codesign
STAGE58=/mnt/l/hakios-artifacts/nx789j/stage2/trial-58-staging
STAGE57=/mnt/l/hakios-artifacts/nx789j/stage2/trial-57-staging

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

# Ensure source integrity of all staged trial-58 kernel patches
grep -q "nx789j_touch_poll_tick" "$XNU/bsd/dev/hakios_nx789j_touch.c"
grep -q "gGPURingSyncMs" "$XNU/iokit/Kernel/RedwoodGPU.cpp"
grep -q "tmp_blob.csb_entitlements == NULL" "$XNU/bsd/kern/ubc_subr.c"
test -f "$XNU/bsd/dev/hakios_nx789j_touch.c.t57.bak"
test -f "$XNU/iokit/Kernel/RedwoodGPU.cpp.t57.bak"
test -f "$XNU/bsd/kern/ubc_subr.c.t57.bak"
test -f "$BASE/out/mach.development.bcm2837.t57"

make -C "$XNU" -j"$(nproc)" \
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
  > "$BASE/xnu-build-t58.log" 2>&1

K_BUILD="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
test -s "$K_BUILD"

# Verify Mach-O arm64e header & critical multi-branch symbols
python3 - "$K_BUILD" << 'PY'
import struct, sys
hdr = open(sys.argv[1], "rb").read(32)
magic, cputype, cpusub = struct.unpack_from("<III", hdr, 0)
assert magic == 0xfeedfacf, f"bad magic {magic:#x}"
assert cputype == 0x0100000c, f"bad cputype {cputype:#x}"
assert (cpusub & 0xffffffff) == 0x80000002, f"bad cpusub {cpusub:#x}"
print(f"KERNEL_MACHO_OK cputype={cputype:#x} cpusub={cpusub:#010x}")
PY

"$NM" -n "$K_BUILD" > "$BASE/tmp_test/kernel-t58-symbols.txt"
grep -q " _hakios_nx789j_touch_init\$" "$BASE/tmp_test/kernel-t58-symbols.txt"
grep -q " _nx789j_touch_thread\$" "$BASE/tmp_test/kernel-t58-symbols.txt"
grep -q "gGPURingSyncMs" "$BASE/tmp_test/kernel-t58-symbols.txt"
grep -q " _cs_blob_create_validated\$" "$BASE/tmp_test/kernel-t58-symbols.txt"
grep -q " _redwood_usb_data_init\$" "$BASE/tmp_test/kernel-t58-symbols.txt"
grep -q " _qcom_usb_data_write\$" "$BASE/tmp_test/kernel-t58-symbols.txt"

mkdir -p "$STAGE58"
cp -f "$K_BUILD" "$BASE/out/mach.development.bcm2837"
cp -f "$K_BUILD" "$STAGE58/mach.development.bcm2837"
cp -f "$STAGE57/hotd" "$STAGE58/hotd"
chmod 755 "$STAGE58/hotd"
"$CODESIGN" -v "$STAGE58/hotd"

K_SHA="$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"
H_SHA="$(sha256sum "$STAGE58/hotd" | awk '{print $1}')"
echo "KERNEL_T58_OK sha256=$K_SHA"
echo "HOTD_T58_COPIED_OK sha256=$H_SHA"
