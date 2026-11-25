#!/bin/bash
set -euo pipefail
BASE=/root/hakios-nx789j
XNU="$BASE/xnu-12377"
SDK="$BASE/sdk/iPhoneOS.xnu.sdk"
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

# Step A: UEFI loader-nx789j.efi (trial-107 4-layer UFS write lock + trial-109 LOADER_INTENT_POWEROFF -> PSCI_SYSTEM_OFF)
if [ "$SKIP_LOADER" -eq 0 ]; then
  echo "=== Building UEFI loader-nx789j.efi (trial-109 poweroff intent + 4-layer UFS write lock) ==="
  bash "$REPO_WIN/scripts/loader/build_loader_nx789j.sh"
  LOADER_OBJ="$BASE/out/loader-nx789j.obj"
  test -s "$LOADER_OBJ"
  for sym in nx_bio_write_blocks nx_bio_flush_blocks nx_ufshc_write4k poweroff; do
    llvm-nm "$LOADER_OBJ" | grep -q "[[:space:]]${sym}$" || {
      echo "MISSING_LOADER_SYMBOL: $sym" >&2
      exit 1
    }
    echo "  LOADER_SYM_OK: $sym"
  done
else
  echo "SKIP_LOADER=1: reusing $BASE/out/loader-nx789j.efi sha256=$(sha256sum "$BASE/out/loader-nx789j.efi" | awk '{print $1}')"
fi

# Step B: Rebuild & ad-hoc sign init_t106 and var_store_t109 (with SIGTERM/SIGINT kqueue save-before-exit)
echo "=== Building & signing init_t106 and var_store_t109 ==="
LIBMINI="$BASE/repo/userland/userland/libmini"
MINI_OBJ="$BASE/repo/userland/userland/obj/mini.o"
START_OBJ="$BASE/repo/userland/userland/obj/start.o"
test -f "$MINI_OBJ" && test -f "$START_OBJ"

xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
  -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
  -I"$LIBMINI" -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
  -o "$BASE/tmp_test/init_t106" \
  "$REPO_WIN/userland/init.c" "$MINI_OBJ" "$START_OBJ"
codesign -f -s - "$BASE/tmp_test/init_t106"
codesign -v "$BASE/tmp_test/init_t106"
chmod 755 "$BASE/tmp_test/init_t106"
echo "INIT_T106_OK size=$(stat -c%s "$BASE/tmp_test/init_t106") sha256=$(sha256sum "$BASE/tmp_test/init_t106" | awk '{print $1}')"

xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
  -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
  -I"$LIBMINI" -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
  -o "$BASE/tmp_test/var_store_t109" \
  "$REPO_WIN/userland/var_store.c" "$MINI_OBJ" "$START_OBJ"
codesign -f -s - "$BASE/tmp_test/var_store_t109"
codesign -v "$BASE/tmp_test/var_store_t109"
chmod 755 "$BASE/tmp_test/var_store_t109"
echo "VAR_STORE_T109_OK size=$(stat -c%s "$BASE/tmp_test/var_store_t109") sha256=$(sha256sum "$BASE/tmp_test/var_store_t109" | awk '{print $1}')"

# Step C: Build XNU kernel with Step 29B (true black OLED screen-off/wake) + Step 29C (PSCI_SYSTEM_OFF + UniXNU#248)
if [ "$SKIP_KERNEL" -eq 0 ]; then
  # Existing NX789J BSD / OSFMK drivers & headers
  cp -f "$SRC/added/bsd/sys/redwood_audio.h" "$XNU/bsd/sys/redwood_audio.h"
  cp -f "$SRC/added/bsd/dev/redwood_audio.c" "$XNU/bsd/dev/redwood_audio.c"
  cp -f "$SRC/added/bsd/dev/redwood_torch.c" "$XNU/bsd/dev/redwood_torch.c"
  cp -f "$SRC/added/bsd/dev/redwood_haptic.c" "$XNU/bsd/dev/redwood_haptic.c"
  cp -f "$SRC/added/bsd/dev/redwood_speaker.c" "$XNU/bsd/dev/redwood_speaker.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_audio.c" "$XNU/bsd/dev/hakios_dada_audio.c"
  cp -f "$SRC/added/bsd/dev/redwood_image.c" "$XNU/bsd/dev/redwood_image.c"
  cp -f "$SRC/added/bsd/dev/hakios_nx789j_modem.c" "$XNU/bsd/dev/hakios_nx789j_modem.c"
  cp -f "$SRC/added/bsd/dev/redwood_input.c" "$XNU/bsd/dev/redwood_input.c"
  cp -f "$SRC/added/osfmk/arm64/loader_return.c" "$XNU/osfmk/arm64/loader_return.c"
  cp -f "$SRC/added/osfmk/arm64/psci_smp.c" "$XNU/osfmk/arm64/psci_smp.c"
  cp -f "$SRC/added/osfmk/arm64/psci_smp.h" "$XNU/osfmk/arm64/psci_smp.h"
  cp -f "$SRC/added/bsd/dev/hakios_dada_gpu.c" "$XNU/bsd/dev/hakios_dada_gpu.c"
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

  # Trial-106/109 DPU/FB/CPU/MASTER + Trial-107/109 UFS + Trial-108 RO probe
  cp -f "$SRC/added/bsd/dev/hakios_dada_cpu.c" "$XNU/bsd/dev/hakios_dada_cpu.c"
  cp -f "$SRC/added/bsd/dev/hakios_dada_dpu.c" "$XNU/bsd/dev/hakios_dada_dpu.c"
  cp -f "$SRC/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp" "$XNU/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
  cp -f "$SRC/added/config/MASTER.arm64.bcm2837" "$XNU/config/MASTER.arm64.bcm2837"
  cp -f "$SRC/added/bsd/dev/redwood_ufs.c" "$XNU/bsd/dev/redwood_ufs.c"
  cp -f "$SRC/added/bsd/dev/redwood_rtc.c" "$XNU/bsd/dev/redwood_rtc.c"
  cp -f "$SRC/added/bsd/miscfs/apfs/apfs_vfsops.c" "$XNU/bsd/miscfs/apfs/apfs_vfsops.c"

  # Idempotently apply kernel patches (all --fuzz=0)
  for pfile in \
    sched-jetsam-t106.patch \
    varstore-shutdown-t107.patch \
    native-union-root-checkdirs.patch \
    shutdown-poweroff-t109.patch \
    pm-quiesce-timeout-t109.patch; do
    if [ "$pfile" = "varstore-shutdown-t107.patch" ] && grep -q "redwood_var_save_on_return" "$XNU/bsd/kern/kern_shutdown.c"; then
      echo "$pfile already applied (present in kern_shutdown.c)"
    elif patch -R -p1 --dry-run -s -d "$XNU" -i "$SRC/$pfile" >/dev/null 2>&1; then
      echo "$pfile already applied"
    else
      patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/$pfile"
    fi
  done

  grep -n "redwood_var_save_on_return" "$XNU/bsd/kern/kern_shutdown.c" | head -n 5
  grep -n "loader_return_for" "$XNU/osfmk/arm64/machine_routines.c" | head -n 5
  grep -n "p == kernproc" "$XNU/bsd/vfs/vfs_syscalls.c" | head -n 5
  grep -n "CONFIG_TASK_MAX" "$XNU/config/MASTER" "$XNU/config/MASTER.arm64.bcm2837"

  # Sync bsd/conf/files (modem driver + redwood_rtc.c)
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
  if ! grep -q "bsd/dev/redwood_rtc.c" "$XNU/bsd/conf/files"; then
    python3 - "$XNU/bsd/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text()
needle = "bsd/dev/hakios_nx789j_modem.c\tstandard\n"
assert needle in txt, "hakios_nx789j_modem.c entry not found in bsd/conf/files"
p.write_text(txt.replace(needle, needle + "bsd/dev/redwood_rtc.c\tstandard\n", 1))
PY
  fi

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
  IOS_SDK="$BASE/sdk/iPhoneOS.sdk"
  xnu-clang -arch arm64e -isysroot "$IOS_SDK" -O1 -bundle \
    -I"$SRC/added/bsd/sys" -framework CoreFoundation \
    -o "$BASE/tmp_test/RedwoodAudio" \
    "$REPO_WIN/userland/audio_plugin.c"
  codesign -f -s - "$BASE/tmp_test/RedwoodAudio"
  codesign -v "$BASE/tmp_test/RedwoodAudio"
  echo "REDWOOD_AUDIO_PLUGIN_OK sha256=$(sha256sum "$BASE/tmp_test/RedwoodAudio" | awk '{print $1}')"

  # Verify pre-built & signed userland artifacts exist and pass codesign
  TORCH_CHECK="${TORCH_DYLIB:-$BASE/tmp_test/libredwood-torch26.dylib}"
  for bin in "$BASE/tmp_test/init_t106" "$BASE/tmp_test/var_store_t109" "$TORCH_CHECK" "$BASE/tmp_test/camera_avtest_stage4"; do
    test -s "$bin"
    codesign -v "$bin"
  done
  test -d "$BASE/tmp_test/CMCaptureResources/V53"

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
    > "$BASE/xnu-build-t109.log" 2>&1

  K_BUILD="$OBJ/mach.development.bcm2837"
  test -s "$K_BUILD"
  cp -f "$K_BUILD" "$BASE/out/mach.development.bcm2837"
  echo "KERNEL_T109_OK sha256=$(sha256sum "$BASE/out/mach.development.bcm2837" | awk '{print $1}')"

  echo "=== Verify CONFIG_TASK_MAX=1024 / CONFIG_THREAD_MAX=3072 ==="
  grep -q 'CONFIG_TASK_MAX="1024"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  grep -q 'CONFIG_THREAD_MAX="3072"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  ! grep -q 'CONFIG_TASK_MAX="512"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  ! grep -q 'CONFIG_THREAD_MAX="1536"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
  echo "  OK: CONFIG_TASK_MAX=1024, CONFIG_THREAD_MAX=3072 (no duplicates)"

  echo "=== Symbol check (Trial-106/107/108 + Trial-109 Step 29B/29C symbols) ==="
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
    MiniIOMobileFramebufferEnd
    MiniIOMobileFramebufferPowerOff
    loader_return_for
    psci_smp_system_off
    redwood_ufs_init
    redwood_ufs_close
    redwood_var_save_on_return
    sysctl__kern_redwood_var_save
    sysctl__kern_redwood_var_busy
    sysctl__kern_redwood_ufs_writes
    redwood_rtc_init
    sysctl__hw_nx789j_rtc_stats
    sysctl__hw_nx789j_bt_probe
    sysctl__hw_nx789j_rm_stats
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
  --init-bin "$BASE/tmp_test/init_t106"
  --var-store-bin "$BASE/tmp_test/var_store_t109"
)
if [ -n "$OUT_DIR" ]; then
  PACK_ARGS+=(--out-dir "$OUT_DIR")
fi
if [ -n "$TORCH_DYLIB" ]; then
  PACK_ARGS+=(--torch-dylib "$TORCH_DYLIB")
fi

python3 "$REPO_WIN/scripts/pack/pack_trial109.py" "${PACK_ARGS[@]}"
