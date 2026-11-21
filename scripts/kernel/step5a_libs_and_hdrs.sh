#!/bin/bash
set -euo pipefail

BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
DEPS="$BASE/deps"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
CACHE_LINUX=/root/nx789j-work/UniXNU/out/nx789j/ipados-17.7.11-21H461/nx789j/tree/.cache/linux
CACHE_INC=/root/nx789j-work/UniXNU/out/nx789j/ipados-17.7.11-21H461/nx789j/tree/.cache/fakeroot/usr/include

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

mkdir -p "$XNU/BUILD/obj/EXPORT_HDRS/libsa"

echo "=== 1. Running installhdrs into $SDK (preserving Availability*.h and TargetConditionals.h) ==="
mkdir -p "$BASE/tmp_hdr_bak"
cp -a "$SDK/usr/include/TargetConditionals.h" "$SDK/usr/include/Availability"*.h "$BASE/tmp_hdr_bak/"
make -C "$XNU" installhdrs -j"$(nproc)" \
  SDKROOT=macosx ARCH_CONFIGS=ARM64 MACHINE_CONFIGS=BCM2837 KERNEL_CONFIGS=DEVELOPMENT \
  ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e \
  RC_DARWIN_KERNEL_VERSION=12377.121.6 \
  TIGHTBEAMC=tightbeamc-not-supported \
  BUILD_WERROR=0 BUILD_LTO=0 DO_CTFMERGE=0 BUILD_DSYM=0 \
  HOST_CC="$HOST_CC" HOST_OS_VERSION=15.0 LOGCOLORS=n \
  MEMORY_SIZE="$(awk '/MemTotal/{printf "%d", $2*1024}' /proc/meminfo)" \
  SYSCTL_HW_PHYSICALCPU="$(nproc)" SYSCTL_HW_LOGICALCPU="$(nproc)" \
  DSTROOT="$SDK" > "$BASE/installhdrs.log" 2>&1 || { tail -n 60 "$BASE/installhdrs.log"; exit 1; }
cp -a "$BASE/tmp_hdr_bak/"* "$SDK/usr/include/"
rm -rf "$BASE/tmp_hdr_bak"
# Fill in any userland headers like uuid/uuid.h without clobbering xnu-12377 or Availability headers
cp -rn "$CACHE_INC/." "$SDK/usr/include/"

echo "=== 2. Running exporthdrs ==="
make -C "$XNU" exporthdrs -j"$(nproc)" \
  SDKROOT="$SDK" SDKROOT_RESOLVED="$SDK" \
  ARCH_CONFIGS=ARM64 MACHINE_CONFIGS=BCM2837 KERNEL_CONFIGS=DEVELOPMENT \
  ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e \
  RC_DARWIN_KERNEL_VERSION=12377.121.6 \
  TIGHTBEAMC=tightbeamc-not-supported \
  BUILD_WERROR=0 BUILD_LTO=0 DO_CTFMERGE=0 BUILD_DSYM=0 \
  HOST_CC="$HOST_CC" HOST_OS_VERSION=15.0 LOGCOLORS=n \
  MEMORY_SIZE="$(awk '/MemTotal/{printf "%d", $2*1024}' /proc/meminfo)" \
  SYSCTL_HW_PHYSICALCPU="$(nproc)" SYSCTL_HW_LOGICALCPU="$(nproc)" \
  > "$BASE/exporthdrs.log" 2>&1 || { tail -n 60 "$BASE/exporthdrs.log"; exit 1; }

HEADERS="$XNU/BUILD/obj/EXPORT_HDRS"
ls -d "$HEADERS/osfmk" "$HEADERS/bsd" "$HEADERS/libkern" "$HEADERS/pexpert" "$HEADERS/iokit" "$HEADERS/security"

echo "=== 3. Smoke-testing iig on OSObject.iig ==="
mkdir -p "$BASE/tmp_test/iig_smoke"
/root/hakios-nx789j/host-bin/iig \
  --def "$XNU/iokit/DriverKit/OSObject.iig" \
  --header "$BASE/tmp_test/iig_smoke/OSObject.h" \
  --impl "$BASE/tmp_test/iig_smoke/OSObject.iig.cpp" \
  --framework-name DriverKit -- \
  -I"$XNU/iokit" -I"$XNU/osfmk" -I"$XNU/bsd" -I"$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd" \
  -I"$XNU/EXTERNAL_HEADERS" -isysroot "$SDK" -x c++ -std=gnu++2b -arch arm64e \
  -D__IIG=1 -DDRIVERKIT_PRIVATE=1 -DPRIVATE_WIFI_ONLY=1
wc -l "$BASE/tmp_test/iig_smoke/OSObject.h" "$BASE/tmp_test/iig_smoke/OSObject.iig.cpp"
head -n 20 "$BASE/tmp_test/iig_smoke/OSObject.h"

echo "=== 4. Building libcc_kext.a, libfirehose_kernel.a, libpthread_kext.a (arm64e) ==="
CLANG_RES="$(xnu-clang -print-resource-dir)"
LIB_DIR="$SDK/usr/local/lib/kernel"
mkdir -p "$LIB_DIR" "$BASE/build-libs/cc_kext" "$BASE/build-libs/firehose" "$BASE/build-libs/pthread"

RT="$CACHE_LINUX/llvm-project/compiler-rt"
LIBC_INC="$CACHE_LINUX/Libc/include"
CC_OBJS=()
for name in InstrProfiling InstrProfilingBuffer InstrProfilingPlatformDarwin InstrProfilingWriter InstrProfilingInternal InstrProfilingVersionVar; do
  xnu-clang -target arm64e-apple-ios26.0 -arch arm64e -isysroot "$SDK" \
    -mkernel -DKERNEL_USE -O3 -fPIC \
    -I"$RT/include" -I"$SDK/System/Library/Frameworks/Kernel.framework/Headers" \
    -idirafter "$LIBC_INC" -idirafter "$XNU/libsyscall/wrappers" \
    -c "$RT/lib/profile/${name}.c" -o "$BASE/build-libs/cc_kext/${name}.o"
  CC_OBJS+=("$BASE/build-libs/cc_kext/${name}.o")
done
/opt/unixnu-linux/CommandLineTools/usr/bin/libtool -static -o "$LIB_DIR/libcc_kext.a" "${CC_OBJS[@]}"

COMMON_K=(-target arm64e-apple-ios26.0 -arch arm64e -isysroot "$SDK" -c -Os -mkernel -nostdinc -fno-builtin
  -DKERNEL=1 -DKERNEL_PRIVATE=1 -DPRIVATE=1 -D__DARWIN_64_BIT_INO_T=1 -DARM64_BOARD_CONFIG_BCM2837
  -I"$HEADERS/osfmk" -I"$HEADERS/bsd" -I"$HEADERS/libkern" -I"$HEADERS/pexpert" -I"$HEADERS/iokit" -I"$HEADERS/security"
  -I"$XNU/EXTERNAL_HEADERS" -isystem "$CLANG_RES/include" -idirafter "$SDK/usr/include")

xnu-clang "${COMMON_K[@]}" -DXNU_KERNEL_PRIVATE=1 \
  -DDISPATCH_USE_DTRACE=0 -DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1 \
  -DOS_ATOMIC_CONFIG_STARVATION_FREE_ONLY=0 -DOS_FIREHOSE_SPI=1 \
  -I"$DEPS/libdispatch" -I"$DEPS/libdispatch/src" -I"$DEPS/libdispatch/src/firehose" \
  -I"$XNU/libkern/firehose" -I"$HEADERS/libkern/os" -I"$SDK/usr/local/include/kernel" \
  -o "$BASE/build-libs/firehose/firehose_buffer.o" "$DEPS/libdispatch/src/firehose/firehose_buffer.c"
/opt/unixnu-linux/CommandLineTools/usr/bin/libtool -static -o "$LIB_DIR/libfirehose_kernel.a" "$BASE/build-libs/firehose/firehose_buffer.o"

PTHREAD="$DEPS/libpthread"
PT_OBJS=()
for f in kern_init kern_support kern_synch; do
  xnu-clang "${COMMON_K[@]}" -fno-common -Wno-int-conversion \
    -D__PTHREAD_EXPOSE_INTERNALS__=1 -Dpthread_kern=pthread_kext_kern -Dcurrent_uthread=pthread_kext_current_uthread \
    -I"$BASE/repo/base/xnu-deps/build/pthread/inc" -I"$PTHREAD" -I"$PTHREAD/include" -I"$PTHREAD/private" \
    -o "$BASE/build-libs/pthread/pthread_${f}.o" "$PTHREAD/kern/${f}.c"
  PT_OBJS+=("$BASE/build-libs/pthread/pthread_${f}.o")
done
/opt/unixnu-linux/CommandLineTools/usr/bin/libtool -static -o "$LIB_DIR/libpthread_kext.a" "${PT_OBJS[@]}"

/opt/unixnu-linux/CommandLineTools/usr/bin/otool -hv "$BASE/build-libs/firehose/firehose_buffer.o" "$BASE/build-libs/pthread/pthread_kern_init.o" "$BASE/build-libs/cc_kext/InstrProfiling.o"
ls -la "$LIB_DIR"
echo "STEP5A_HDRS_AND_LIBS_OK"
