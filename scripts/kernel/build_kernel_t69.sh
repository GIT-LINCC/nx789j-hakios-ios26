#!/bin/bash
set -euo pipefail
BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
REPO_WIN=/mnt/h/nx789j-hakios-ios26
NM=/opt/unixnu-linux/CommandLineTools/usr/bin/nm
STAGE69=/mnt/l/hakios-artifacts/nx789j/stage2/trial-69-staging
ATH12K_OBJ="$BASE/build-ath12k-nx789j/out/ath12k.o"
USBCDC_LIB="$BASE/build-usbcdc/libNx789jUsbCdc.a"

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

cp -f "$REPO_WIN/usbcdc/soc/QcomSm8750Phy.c" "$BASE/usbcdc-src/soc/QcomSm8750Phy.c"
cp -f "$REPO_WIN/usbcdc/kernel/QcomXnuUsbDebug.c" "$BASE/usbcdc-src/kernel/QcomXnuUsbDebug.c"
python3 "$REPO_WIN/scripts/kernel/build_usbcdc_12377.py"
test -s "$USBCDC_LIB"

if [ ! -s "$ATH12K_OBJ" ]; then
  sed -i 's/\r$//' "$REPO_WIN/scripts/kernel/build_ath12k_nx789j.sh"
  bash "$REPO_WIN/scripts/kernel/build_ath12k_nx789j.sh"
fi
test -s "$ATH12K_OBJ"

cp -f "$REPO_WIN/patches/xnu-12377/added/bsd/sys/redwood_sta.h" "$XNU/bsd/sys/redwood_sta.h"
cp -f "$REPO_WIN/patches/xnu-12377/added/libkern/amfi/miniamfi_entitlements.cpp" "$XNU/libkern/amfi/miniamfi_entitlements.cpp"
for f in hakios_soc.c redwood_ufs.c redwood_input.c redwood_battery.c redwood_image.c redwood_adsp.c \
         hakios_dada_wifi.c hakios_dada_wlan.c redwood_apple80211.c redwood_sta.c redwood_net.c \
         hakios_dada_cpu.c hakios_nx789j_touch.c; do
  cp -f "$REPO_WIN/patches/xnu-12377/added/bsd/dev/$f" "$XNU/bsd/dev/$f"
done

if [ -d "$XNU/BUILD" ]; then
  find "$XNU/BUILD" -name "redwood_sta.h" -exec cp -f "$XNU/bsd/sys/redwood_sta.h" {} \; || true
  rm -f "$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/dev/hakios_dada_cpu.o" \
        "$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837" || true
fi

grep -q "wifi_on == 0 && ddr_active_ib != 0" "$XNU/bsd/dev/hakios_dada_cpu.c"
grep -q "hakios_dada_wifi_max_bw" "$XNU/bsd/dev/hakios_dada_wifi.c"
grep -q "sm8750_phy_woken" "$BASE/usbcdc-src/kernel/QcomXnuUsbDebug.c"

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
  > "$BASE/xnu-build-t69.log" 2>&1

K_BUILD="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
test -s "$K_BUILD"

python3 - "$K_BUILD" << 'PY'
import struct, sys
hdr = open(sys.argv[1], "rb").read(32)
magic, cputype, cpusub = struct.unpack_from("<III", hdr, 0)
assert magic == 0xfeedfacf, f"bad magic {magic:#x}"
assert cputype == 0x0100000c, f"bad cputype {cputype:#x}"
assert (cpusub & 0xffffffff) == 0x80000002, f"bad cpusub {cpusub:#x}"
print(f"KERNEL_MACHO_OK cputype={cputype:#x} cpusub={cpusub:#010x}")
PY

"$NM" -n "$K_BUILD" > "$BASE/tmp_test/kernel-t69-symbols.txt"
grep -q " _hakios_nx789j_touch_init\$" "$BASE/tmp_test/kernel-t69-symbols.txt"
grep -q " _nw_wifi_start\$" "$BASE/tmp_test/kernel-t69-symbols.txt"
grep -q " _hakios_dada_wifi_max_bw\$" "$BASE/tmp_test/kernel-t69-symbols.txt"
grep -q " _QcomSm8750UsbPhyWake\$" "$BASE/tmp_test/kernel-t69-symbols.txt"

mkdir -p "$STAGE69"
cp -f "$K_BUILD" "$BASE/out/mach.development.bcm2837"
cp -f "$K_BUILD" "$STAGE69/mach.development.bcm2837"
K_SHA="$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"
echo "KERNEL_T69_OK sha256=$K_SHA"
