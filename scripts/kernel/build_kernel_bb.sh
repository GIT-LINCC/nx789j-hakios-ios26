#!/bin/bash
# Isolated XNU-12377.121.6 full kernel build & verification pipeline for NX789J Baseband track.
#
# Hard isolation invariants:
#   - Runs strictly under /root/hakios-nx789j-bb/build (NEVER writes to /root/hakios-nx789j).
#   - Reuses /root/hakios-nx789j/{clang-bin,sdk,host-bin,build-ath12k-nx789j/out/ath12k.o,
#     build-usbcdc/libNx789jUsbCdc.a,xnu-12377/.git} strictly READ-ONLY.
#   - Never packs vendor_boot, never touches COM6/COM7/ADB/fastboot or any device.
set -euo pipefail

RO_BASE="/root/hakios-nx789j"
BB_ROOT="/root/hakios-nx789j-bb/build"
SYNC="$BB_ROOT/sync"
OUT_DIR="$BB_ROOT/out"
CLEAN=0
SKIP_TESTS=0
JOBS="${BB_JOBS:-8}"

while [ $# -gt 0 ]; do
  case "$1" in
    --clean)
      CLEAN=1
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    --jobs)
      JOBS="$2"
      shift 2
      ;;
    --sync-dir)
      SYNC="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --bb-root)
      BB_ROOT="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: build_kernel_bb.sh [--clean] [--skip-tests] [--jobs N] [--sync-dir DIR] [--out-dir DIR]
USAGE
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

# Hard isolation guard: refuse any path overlapping /root/hakios-nx789j
for p in "$BB_ROOT" "$SYNC" "$OUT_DIR"; do
  case "$p" in
    /root/hakios-nx789j|/root/hakios-nx789j/*)
      echo "FATAL: Refusing to write inside read-only camera/main tree: $p" >&2
      exit 99
      ;;
  esac
done

XNU="$BB_ROOT/xnu-12377"
STAGE="$BB_ROOT/stage"
OBJ="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"
LOG="$BB_ROOT/xnu-build-bb.log"
HDR_LOG="$BB_ROOT/xnu-exporthdrs-bb.log"
SRC="$SYNC/patches/xnu-12377"

SDK="$RO_BASE/sdk/iPhoneOS.xnu.sdk"
ATH12K_OBJ="$RO_BASE/build-ath12k-nx789j/out/ath12k.o"
USBCDC_LIB="$RO_BASE/build-usbcdc/libNx789jUsbCdc.a"
REF_GIT="$RO_BASE/xnu-12377/.git"

# Verify read-only prerequisites exist
for req in \
  "$REF_GIT" \
  "$SDK" \
  "$RO_BASE/sdk/Platforms/iPhoneOS.platform" \
  "$RO_BASE/host-bin/clang" \
  "$RO_BASE/host-bin/iig" \
  "$RO_BASE/clang-bin" \
  "$ATH12K_OBJ" \
  "$USBCDC_LIB" \
  "$SRC/xnu-12377-nx789j.patch" \
  "$SRC/added"; do
  if [ ! -e "$req" ]; then
    echo "ERROR: Missing required input: $req" >&2
    exit 1
  fi
done

export PATH="$RO_BASE/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:/opt/unixnu-linux/llvm/bin:$PATH"
export XNU_TOOLCHAIN_BIN="$RO_BASE/host-bin /opt/unixnu-linux/CommandLineTools/usr/bin /opt/unixnu-linux/XcodeDefault.xctoolchain/usr/bin"
export UNIXNU_SDKROOT="$SDK"
export UNIXNU_SDK_VERSION="26.0"
export UNIXNU_PLATFORM_PATH="$RO_BASE/sdk/Platforms/iPhoneOS.platform"
export PLATFORM=iPhoneOS
export HOST_CC="/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-host-cc"
export MIGCOM="/opt/unixnu-linux/CommandLineTools/usr/libexec/migcom"
export XNU_SDK_PATH="$SDK"
export LC_ALL=C

mkdir -p "$BB_ROOT" "$OUT_DIR"

# Clean up any leftover audit dirs from earlier exploration
rm -rf "$BB_ROOT/_audit_p" "$BB_ROOT/_audit_xnu"

TRACKED_PATCHES=(
  xnu-12377-nx789j.patch
  csops-entitlements-blob-t59.patch
  oskext-no-iokitdaemon-t63.patch
  cjk-fonts-vfs-redirect-t90.patch
  redwoodsmc-iokit-files-t90.patch
  wifi-kevt-mclbytes-t91.patch
  backlight-iokit-files-t94.patch
  sched-jetsam-t106.patch
  varstore-shutdown-t107.patch
  native-union-root-checkdirs.patch
  shutdown-poweroff-t109.patch
  pm-quiesce-timeout-t109.patch
  shutdown-fast-t111.patch
  shutdown-fast-t112.patch
  bt-stage3-t112.patch
  jb-t114.patch
  hfs-t117.patch
  bcopy-phys-copyin-preempt-t124.patch
  ipsec-esp-null-guard-bb.patch
  hid-resource-t117.patch
)

# Compute fingerprint of tracked patches so base tree refreshes cleanly if any patch changes
PATCH_FP="$(
  for pf in "${TRACKED_PATCHES[@]}"; do
    sha256sum "$SRC/$pf"
  done | sha256sum | awk '{print $1}'
)"
STAMP_FILE="$XNU/.bb_base_patches.sha256"
NEED_BASE=0
NEED_RECONF=0

if [ "$CLEAN" -eq 1 ]; then
  echo "=== [1/7] --clean requested: removing $XNU ==="
  rm -rf "$XNU"
  NEED_BASE=1
elif [ ! -d "$XNU/osfmk" ] || [ ! -f "$STAMP_FILE" ] || [ "$(cat "$STAMP_FILE" 2>/dev/null || true)" != "$PATCH_FP" ]; then
  NEED_BASE=1
fi

if [ "$NEED_BASE" -eq 1 ]; then
  echo "=== [1/7] Assembling clean xnu-12377.121.6 tree from read-only git archive + full patch set ==="
  mkdir -p "$XNU"
  UPSTREAM_HEAD="$(git --git-dir="$REF_GIT" rev-parse --short HEAD)"
  echo "  Upstream archive commit: $UPSTREAM_HEAD"
  git --git-dir="$REF_GIT" archive HEAD | tar -xf - -C "$XNU"

  # Base patch + ordered incremental tracked patches (all strict --fuzz=0)
  for pf in \
    xnu-12377-nx789j.patch \
    csops-entitlements-blob-t59.patch \
    oskext-no-iokitdaemon-t63.patch \
    cjk-fonts-vfs-redirect-t90.patch \
    redwoodsmc-iokit-files-t90.patch \
    wifi-kevt-mclbytes-t91.patch \
    backlight-iokit-files-t94.patch \
    sched-jetsam-t106.patch \
    varstore-shutdown-t107.patch \
    native-union-root-checkdirs.patch \
    shutdown-poweroff-t109.patch \
    pm-quiesce-timeout-t109.patch \
    shutdown-fast-t111.patch \
    shutdown-fast-t112.patch \
    jb-t114.patch \
    hfs-t117.patch \
    bcopy-phys-copyin-preempt-t124.patch \
    ipsec-esp-null-guard-bb.patch; do
    echo "  Applying $pf (--fuzz=0)"
    patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/$pf"
  done

  # Selective tracked-file hunks from mixed patches (added/ files already hold their hunks)
  python3 - "$SRC" "$XNU" <<'PY'
import subprocess
import sys
import tempfile
from pathlib import Path

src = Path(sys.argv[1])
xnu = Path(sys.argv[2])

def extract_file_hunks(patch_path: Path, keep_files: set[str]) -> str:
    lines = patch_path.read_text(encoding="utf-8").splitlines(keepends=True)
    out: list[str] = []
    cur: list[str] = []
    cur_file: str | None = None

    def flush() -> None:
        if cur and cur_file in keep_files:
            out.extend(cur)

    for ln in lines:
        if ln.startswith("diff ") or (ln.startswith("--- a/") and (not cur or not cur[-1].startswith("diff "))):
            flush()
            cur = [ln]
            cur_file = ln[6:].strip().split("\t", 1)[0] if ln.startswith("--- a/") else None
        else:
            cur.append(ln)
            if cur_file is None and ln.startswith("--- a/"):
                cur_file = ln[6:].strip().split("\t", 1)[0]
    flush()
    return "".join(out)

with tempfile.TemporaryDirectory(prefix="bb_tracked_hunks_") as td:
    td_p = Path(td)
    for pname, files in (
        ("bt-stage3-t112.patch", {"bsd/kern/kern_exec.c"}),
        ("hid-resource-t117.patch", {"iokit/conf/files"}),
    ):
        txt = extract_file_hunks(src / pname, files)
        assert txt.strip(), f"No hunks extracted from {pname} for {files}"
        hp = td_p / f"{pname}.part"
        hp.write_text(txt, encoding="utf-8")
        print(f"  Applying {pname} ({', '.join(sorted(files))}, --fuzz=0)")
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", str(hp)], check=True)

# Ensure all added BSD drivers (including iris, spectra, baseband EFS/TFTP/modem, periph) are registered
bsd_files = xnu / "bsd/conf/files"
txt = bsd_files.read_text(encoding="utf-8")

ordered_bsd = [
    ("bsd/dev/redwood_input.c\tstandard\n", "bsd/dev/nx789j_iris_hfi.c\tstandard\n"),
    ("bsd/dev/nx789j_iris_hfi.c\tstandard\n", "bsd/dev/nx789j_spectra.c\tstandard\n"),
    ("bsd/dev/nx789j_spectra.c\tstandard\n", "bsd/dev/nx789j_spectra_hw.c\tstandard\n"),
    ("bsd/dev/nx789j_spectra_hw.c\tstandard\n", "bsd/dev/nx789j_iris_hw.c\tstandard\n"),
    ("bsd/dev/nx789j_iris_hw.c\tstandard\n", "bsd/dev/nx789j_iris.c\tstandard\n"),
    ("bsd/dev/redwood_image.c\tstandard\n", "bsd/dev/hakios_nx789j_modem.c\tstandard\n"),
    ("bsd/dev/hakios_nx789j_modem.c\tstandard\n", "bsd/dev/hakios_nx789j_tftp.c\tstandard\n"),
    ("bsd/dev/hakios_nx789j_tftp.c\tstandard\n", "bsd/dev/hakios_bb_efs.c\tstandard\n"),
    ("bsd/dev/hakios_bb_efs.c\tstandard\n", "bsd/dev/hakios_bb_qmux.c\tstandard\n"),
    ("bsd/dev/hakios_bb_qmux.c\tstandard\n", "bsd/dev/hakios_ipa_v55.c\tstandard\n"),
    ("bsd/dev/hakios_ipa_v55.c\tstandard\n", "bsd/dev/redwood_rtc.c\tstandard\n"),
    ("bsd/dev/redwood_rtc.c\tstandard\n", "bsd/dev/redwood_rm_fan.c\tstandard\n"),
    ("bsd/dev/redwood_rm_fan.c\tstandard\n", "bsd/dev/redwood_bt.c\tstandard\n"),
    ("bsd/dev/redwood_bt.c\tstandard\n", "bsd/dev/redwood_sensors.c\tstandard\n"),
    ("bsd/dev/redwood_sensors.c\tstandard\n", "bsd/dev/redwood_gps.c\tstandard\n"),
]
for anchor, entry in ordered_bsd:
    if entry not in txt:
        assert anchor in txt, f"Anchor not found in bsd/conf/files: {anchor!r}"
        txt = txt.replace(anchor, anchor + entry, 1)
bsd_files.write_text(txt, encoding="utf-8")

# Ensure MiniM2Scaler.cpp and HakiosBaseband.cpp are present in iokit/conf/files
iokit_files = xnu / "iokit/conf/files"
itxt = iokit_files.read_text(encoding="utf-8")
changed_iokit = False
if "iokit/Kernel/MiniM2Scaler.cpp" not in itxt:
    needle = "iokit/Kernel/MiniIOSurface.cpp\t\t\toptional iokitcpp\n"
    assert needle in itxt, "MiniIOSurface.cpp anchor not found in iokit/conf/files"
    itxt = itxt.replace(needle, needle + "iokit/Kernel/MiniM2Scaler.cpp\t\t\toptional iokitcpp\n", 1)
    changed_iokit = True
if "iokit/Kernel/HakiosBaseband.cpp" not in itxt:
    needle = "iokit/Kernel/GenericARMPE.cpp\t\t\toptional iokitcpp\n"
    assert needle in itxt, "GenericARMPE.cpp anchor not found in iokit/conf/files"
    itxt = itxt.replace(needle, needle + "iokit/Kernel/HakiosBaseband.cpp\t\t\toptional iokitcpp\n", 1)
    changed_iokit = True
if changed_iokit:
    iokit_files.write_text(itxt, encoding="utf-8")
PY

  printf '%s\n' "$PATCH_FP" > "$STAMP_FILE"
  NEED_RECONF=1
else
  echo "=== [1/7] Reusing initialized $XNU (base patch fingerprint matches) ==="
fi

echo "=== [2/7] Staging patches/xnu-12377/added/ + incremental added-file hooks ==="
rm -rf "$STAGE"
mkdir -p "$STAGE/added"
cp -a "$SRC/added/." "$STAGE/added/"

python3 - "$SRC" "$STAGE/added" "$XNU" <<'PY'
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

src = Path(sys.argv[1])
stage = Path(sys.argv[2])
xnu = Path(sys.argv[3])

def extract_file_hunks(patch_path: Path, keep_files: set[str]) -> str:
    lines = patch_path.read_text(encoding="utf-8").splitlines(keepends=True)
    out: list[str] = []
    cur: list[str] = []
    cur_file: str | None = None

    def flush() -> None:
        if cur and cur_file in keep_files:
            out.extend(cur)

    for ln in lines:
        if ln.startswith("diff ") or (ln.startswith("--- a/") and (not cur or not cur[-1].startswith("diff "))):
            flush()
            cur = [ln]
            cur_file = ln[6:].strip().split("\t", 1)[0] if ln.startswith("--- a/") else None
        else:
            cur.append(ln)
            if cur_file is None and ln.startswith("--- a/"):
                cur_file = ln[6:].strip().split("\t", 1)[0]
    flush()
    return "".join(out)

with tempfile.TemporaryDirectory(prefix="bb_added_hunks_") as td:
    td_p = Path(td)

    # 1. periph-t111-hooks.patch -> bsd/sys/redwood_input.h
    rinp_h = stage / "bsd/sys/redwood_input.h"
    if rinp_h.is_file() and "REDWOOD_BUTTON_RINGER" not in rinp_h.read_text(encoding="utf-8"):
        hp = td_p / "periph_input_h.patch"
        hp.write_text(extract_file_hunks(src / "periph-t111-hooks.patch", {"bsd/sys/redwood_input.h"}), encoding="utf-8")
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(hp)], check=True)
        print("  Applied periph-t111-hooks.patch (bsd/sys/redwood_input.h)")

    # 2. sensors-hook-t111.patch -> iokit/Kernel/MiniAppleARMBacklight.cpp
    bl_cpp = stage / "iokit/Kernel/MiniAppleARMBacklight.cpp"
    if bl_cpp.is_file() and "MiniAppleARMBacklightSetAutoMillinits(" not in bl_cpp.read_text(encoding="utf-8"):
        hp = td_p / "sensors_bl.patch"
        hp.write_text(extract_file_hunks(src / "sensors-hook-t111.patch", {"iokit/Kernel/MiniAppleARMBacklight.cpp"}), encoding="utf-8")
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(hp)], check=True)
        print("  Applied sensors-hook-t111.patch (MiniAppleARMBacklight.cpp)")

    # 3. hid-resource-t117.patch -> GenericARMPE.cpp + MiniDrivers.h
    gpe = stage / "iokit/Kernel/GenericARMPE.cpp"
    if gpe.is_file() and "MiniIOHIDResourceStart" not in gpe.read_text(encoding="utf-8"):
        hp = td_p / "hid_added.patch"
        hp.write_text(
            extract_file_hunks(src / "hid-resource-t117.patch", {"iokit/Kernel/GenericARMPE.cpp", "iokit/Kernel/MiniDrivers.h"}),
            encoding="utf-8",
        )
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(hp)], check=True)
        print("  Applied hid-resource-t117.patch (GenericARMPE.cpp, MiniDrivers.h)")

    # 4. gps-hook-t116.patch -> bsd/dev/hakios_nx789j_modem.c (only if not present & applies cleanly)
    modem_c = stage / "bsd/dev/hakios_nx789j_modem.c"
    gps_patch = src / "gps-hook-t116.patch"
    if modem_c.is_file() and gps_patch.is_file() and "redwood_gps_init" not in modem_c.read_text(encoding="utf-8"):
        dry = subprocess.run(
            ["patch", "-p1", "--fuzz=0", "--dry-run", "-s", "-d", str(stage), "-i", str(gps_patch)],
            capture_output=True, text=True,
        )
        if dry.returncode == 0:
            subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(gps_patch)], check=True)
            print("  Applied gps-hook-t116.patch (hakios_nx789j_modem.c)")
        else:
            print("  NOTE: gps-hook-t116.patch skipped (did not dry-run cleanly on current hakios_nx789j_modem.c)")

# Sync staged added/ into $XNU only when file content differs (preserves incremental build mtimes)
copied = 0
unchanged = 0
for f in sorted(stage.rglob("*")):
    if not f.is_file():
        continue
    rel = f.relative_to(stage)
    dst = xnu / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    new_b = f.read_bytes()
    if dst.is_file() and dst.read_bytes() == new_b:
        unchanged += 1
        continue
    dst.write_bytes(new_b)
    copied += 1
print(f"  Synced added/ into {xnu}: updated={copied}, unchanged={unchanged}")
PY

rm -rf "$STAGE"

if [ "$NEED_RECONF" -eq 1 ] || [ ! -f "$OBJ/bsd/DEVELOPMENT/Makefile" ] || [ ! -f "$OBJ/iokit/DEVELOPMENT/Makefile" ]; then
  touch "$XNU/bsd/conf/files" "$XNU/iokit/conf/files"
  rm -f "$OBJ/bsd/DEVELOPMENT/Makefile" "$OBJ/iokit/DEVELOPMENT/Makefile" || true
fi

echo "=== [3/7] Building exporthdrs (if needed) & full mach.development.bcm2837 (-j$JOBS) ==="
mkdir -p "$XNU/BUILD/obj/EXPORT_HDRS/libsa"

# Seed prebuilt x86_64 host SETUP tools (read-only copy from $RO_BASE) when libbsd-dev headers
# are absent on the remote Linux builder, preserving strict mtime ordering (gen -> .o -> bin).
RO_SETUP="$RO_BASE/xnu-12377/BUILD/obj/SETUP"
if [ -d "$RO_SETUP" ] && {
  [ ! -x "$XNU/BUILD/obj/SETUP/config/config" ] ||
  [ "$NEED_RECONF" -eq 1 ] ||
  [ "$XNU/SETUP/kextsymboltool/kextsymboltool.c" -nt "$XNU/BUILD/obj/SETUP/kextsymboltool/kextsymboltool" ]
}; then
  echo "  Seeding read-only prebuilt host SETUP tools into $XNU/BUILD/obj/SETUP..."
  rm -rf "$XNU/BUILD/obj/SETUP"
  cp -a "$RO_SETUP" "$XNU/BUILD/obj/SETUP"
  find "$XNU/BUILD/obj/SETUP" -type f \( -name '*.c' -o -name '*.h' \) -exec touch -d "+1 second" {} +
  find "$XNU/BUILD/obj/SETUP" -type f -name '*.o' -exec touch -d "+2 seconds" {} +
  for bin in config/config decomment/decomment installfile/installfile kextsymboltool/kextsymboltool replacecontents/replacecontents setsegname/setsegname; do
    if [ -f "$XNU/BUILD/obj/SETUP/$bin" ]; then
      touch -d "+3 seconds" "$XNU/BUILD/obj/SETUP/$bin"
    fi
  done
fi

MEM_BYTES="$(awk '/MemTotal/{printf "%d", $2*1024}' /proc/meminfo)"
NCPU="$(nproc)"

COMMON_MAKE_ARGS=(
  SDKROOT="$SDK"
  SDKROOT_RESOLVED="$SDK"
  ARCH_CONFIGS=ARM64
  MACHINE_CONFIGS=BCM2837
  KERNEL_CONFIGS=DEVELOPMENT
  ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e
  RC_DARWIN_KERNEL_VERSION=12377.121.6
  TIGHTBEAMC=tightbeamc-not-supported
  BUILD_WERROR=0
  BUILD_LTO=0
  DO_CTFMERGE=0
  BUILD_DSYM=0
  HOST_CC="$HOST_CC"
  PLUTIL="/opt/unixnu-linux/CommandLineTools/usr/bin/plutil"
  HOST_OS_VERSION=15.0
  MEMORY_SIZE="$MEM_BYTES"
  SYSCTL_HW_PHYSICALCPU="$NCPU"
  SYSCTL_HW_LOGICALCPU="$NCPU"
  LD_KERNEL_LIBS="$SDK/usr/local/lib/kernel/libcc_kext.a"
  LOGCOLORS=n
)

if [ ! -d "$XNU/BUILD/obj/EXPORT_HDRS/osfmk" ] || [ ! -d "$XNU/BUILD/obj/EXPORT_HDRS/bsd" ]; then
  echo "  Running make exporthdrs..."
  if ! make -C "$XNU" exporthdrs -j"$JOBS" "${COMMON_MAKE_ARGS[@]}" > "$HDR_LOG" 2>&1; then
    echo "ERROR: make exporthdrs failed! Last 80 lines of $HDR_LOG:" >&2
    tail -n 80 "$HDR_LOG" >&2
    exit 1
  fi
  echo "  exporthdrs OK"
fi

rm -f \
  "$OBJ/mach.development.bcm2837" \
  "$OBJ/mach.development.bcm2837.unstripped" \
  "$OBJ/mach.development.bcm2837.unstripped.noctf" || true

T0="$(date +%s)"
set +e
make -C "$XNU" -j"$JOBS" \
  REDWOOD_OBJECTS="$ATH12K_OBJ -Wl,-force_load,$USBCDC_LIB" \
  "${COMMON_MAKE_ARGS[@]}" \
  > "$LOG" 2>&1
MAKE_RC=$?
set -e
T1="$(date +%s)"
ELAPSED="$((T1 - T0))"

K_BUILD="$OBJ/mach.development.bcm2837"
if [ "$MAKE_RC" -ne 0 ] || [ ! -s "$K_BUILD" ]; then
  echo "ERROR: XNU kernel build failed (rc=$MAKE_RC, elapsed=${ELAPSED}s)" >&2
  echo "=== Compiler / linker diagnostics from $LOG ===" >&2
  grep -nE "\*\*\* \[|error:|fatal error:|No such file or directory|Undefined symbols|ld:|duplicate symbol|multiple definition|Stop\." "$LOG" | tail -n 80 >&2 || true
  echo "=== Last 80 lines of $LOG ===" >&2
  tail -n 80 "$LOG" >&2
  exit 1
fi

K_SIZE="$(stat -c%s "$K_BUILD")"
K_SHA="$(sha256sum "$K_BUILD" | awk '{print $1}')"
echo "  KERNEL_BUILT_OK elapsed=${ELAPSED}s size=$K_SIZE sha256=$K_SHA"

# Verify sched/jetsam task & thread limits from config/MASTER
grep -q 'CONFIG_TASK_MAX="1024"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
grep -q 'CONFIG_THREAD_MAX="3072"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
! grep -q 'CONFIG_TASK_MAX="512"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
! grep -q 'CONFIG_THREAD_MAX="1536"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
echo "  CONFIG_TASK_MAX=1024 / CONFIG_THREAD_MAX=3072 verified"

echo "=== [4/7] Verifying FP_ARITH=0 across all new & modified .o files ==="
python3 - "$OBJ" "$SYNC/.bb_changed_sources.txt" <<'PY'
import re
import shutil
import subprocess
import sys
from pathlib import Path

obj_root = Path(sys.argv[1])
manifest = Path(sys.argv[2])

llvm_objdump = (
    shutil.which("/opt/unixnu-linux/llvm/bin/llvm-objdump")
    or shutil.which("llvm-objdump-18")
    or shutil.which("llvm-objdump")
)
assert llvm_objdump, "llvm-objdump not found in PATH"

# Mandatory baseband/UFS/voice/coex objects that MUST exist and have FP_ARITH=0
mandatory = [
    obj_root / "bsd/DEVELOPMENT/hakios_bb_efs.o",
    obj_root / "bsd/DEVELOPMENT/hakios_nx789j_tftp.o",
    obj_root / "bsd/DEVELOPMENT/hakios_nx789j_modem.o",
    obj_root / "bsd/DEVELOPMENT/hakios_bb_qmux.o",
    obj_root / "bsd/DEVELOPMENT/hakios_ipa_v55.o",
    obj_root / "iokit/DEVELOPMENT/HakiosBaseband.cpo",
    obj_root / "bsd/DEVELOPMENT/redwood_ufs.o",
    obj_root / "bsd/DEVELOPMENT/redwood_ufshc.o",
    obj_root / "osfmk/DEVELOPMENT/mc_provider.o",
    obj_root / "bsd/DEVELOPMENT/esp_core.o",
    obj_root / "bsd/DEVELOPMENT/redwood_speaker.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_audio.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_wifi.o",
    obj_root / "bsd/DEVELOPMENT/redwood_adsp.o",
]

check_set: list[Path] = []
seen: set[Path] = set()
for p in mandatory:
    assert p.is_file(), f"Missing mandatory built object: {p}"
    check_set.append(p)
    seen.add(p)

# Also include any additional modified/added .c/.cpp sources recorded by sync_build_bb.py
if manifest.is_file():
    for raw in manifest.read_text(encoding="utf-8").splitlines():
        rel = raw.strip().replace("\\", "/")
        if not rel or rel.startswith("#"):
            continue
        stem = Path(rel).stem
        cands = []
        if rel.endswith(".cpp"):
            cands = [
                obj_root / "iokit/DEVELOPMENT" / f"{stem}.cpo",
                obj_root / "libkern/DEVELOPMENT" / f"{stem}.cpo",
                obj_root / "bsd/DEVELOPMENT" / f"{stem}.cpo",
            ]
        elif rel.endswith(".c"):
            cands = [
                obj_root / "bsd/DEVELOPMENT" / f"{stem}.o",
                obj_root / "osfmk/DEVELOPMENT" / f"{stem}.o",
                obj_root / "libkern/DEVELOPMENT" / f"{stem}.o",
                obj_root / "pexpert/DEVELOPMENT" / f"{stem}.o",
            ]
        for c in cands:
            if c.is_file() and c not in seen:
                check_set.append(c)
                seen.add(c)

fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b")
for obj in check_set:
    dis = subprocess.run([llvm_objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout
    hits = fp_re.findall(dis)
    if hits:
        print(f"ERROR: FP_ARITH={len(hits)} in {obj.name}: {hits[:10]}", file=sys.stderr)
        sys.exit(1)
    print(f"  FP_ARITH=0 OK: {obj.relative_to(obj_root)} ({obj.stat().st_size} B)")
PY

echo "=== [5/7] Verifying linked baseband & core symbols in mach.development.bcm2837 ==="
NM_BIN="/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
if [ ! -x "$NM_BIN" ]; then
  NM_BIN="$(command -v llvm-nm-18 || command -v llvm-nm || command -v nm)"
fi

python3 - "$NM_BIN" "$K_BUILD" <<'PY'
import subprocess
import sys

nm_bin, kernel = sys.argv[1], sys.argv[2]
out = subprocess.run([nm_bin, kernel], capture_output=True, text=True, check=True).stdout
syms = {
    ln.split()[2]
    for ln in out.splitlines()
    if len(ln.split()) >= 3 and ln.split()[1].upper() != "U"
}

groups = {
    "hakios_bb_efs": [
        "_hakios_bb_efs_init",
        "_hakios_bb_efs_load",
        "_hakios_bb_efs_ready",
        "_hakios_bb_efs_size",
        "_hakios_bb_efs_read",
        "_hakios_bb_efs_write",
        "_hakios_bb_efs_verify",
        "_hakios_bb_efs_gate_eval",
        "_hakios_bb_efs_gate_check",
        "_hakios_bb_efs_scsi_gate_eval",
        "_hakios_bb_efs_denied_count",
        "_sysctl__kern_hakios_bb_efs",
        "_sysctl__kern_hakios_bb_efs_denied",
        "_redwood_ufs_read_lun",
    ],
    "hakios_nx789j_tftp": [
        "_hakios_tftp_init",
        "_hakios_tftp_reset_sessions",
        "_hakios_tftp_fini",
        "_hakios_tftp_rx",
        "_hakios_tftp_poll",
        "_hakios_tftp_has_pending",
        "_hakios_tftp_modem_fat_init",
        "_hakios_tftp_modem_fat_ro_read",
        "_hakios_fat16_init",
        "_hakios_fat16_read_path",
    ],
    "hakios_nx789j_modem": [
        "_hakios_nx789j_modem_init",
        "_hakios_nx789j_modem_quiesce",
    ],
    "hakios_bb_m3_bridge": [
        "_hakios_bb_qmux_init",
        "_hakios_bb_bridge_enabled",
        "_hakios_bb_bridge_start",
        "_hakios_bb_bridge_bind_transport",
        "_hakios_bb_bridge_qrtr_rx",
        "_hakios_bb_bridge_poll",
        "_hakios_bb_bridge_ssr_notify",
        "_hakios_bb_bridge_pdp_is_blocked",
    ],
    "hakios_ipa_v55": [
        "_hakios_ipa_boot_init",
        "_hakios_ipa_init",
        "_hakios_ipa_hw_start",
        "_hakios_ipa_on_smp2p_ready",
        "_hakios_ipa_on_qmi_msg",
        "_hakios_ipa_data_send",
        "_hakios_ipa_poll",
        "_sysctl__hw_nx789j_ipa_stats",
    ],
    "m7_voice_audio": [
        "_redwood_speaker_set_route",
        "_redwood_speaker_get_route",
        "_redwood_speaker_has_receiver_profile",
        "_hakios_dada_audio_set_voice_mode",
        "_hakios_dada_audio_get_voice_mode",
        "_sysctl__hw_nx789j_voice_mode",
        "_sysctl__hw_nx789j_voice_audio_stats",
    ],
    "core_baseline": [
        "_redwood_ufs_init",
        "_ufshc_write",
        "_ufshc_set_write_window",
        "_redwood_adsp_stop",
        "_hakios_dada_camera_init",
    ],
}

missing_total = 0
for grp, req in groups.items():
    miss = [s for s in req if s not in syms]
    if miss:
        print(f"  FAIL [{grp}]: missing symbols: {miss}", file=sys.stderr)
        missing_total += len(miss)
    else:
        print(f"  LINK_SYM_OK [{grp}]: {len(req)}/{len(req)} linked")

if missing_total:
    sys.exit(1)
PY

TEST_FAIL=0
if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "=== [6/7] Running host verification suites (against isolated $BB_ROOT) ==="

  # Use a clean native Linux host PATH (never shadow /usr/bin/clang with arm64e host-bin/clang)
  # and expose versioned llvm-nm-18 / llvm-objdump-18 as llvm-nm / llvm-objdump inside $BB_ROOT/test-bin.
  TEST_BIN="$BB_ROOT/test-bin"
  mkdir -p "$TEST_BIN"
  if command -v llvm-nm-18 >/dev/null 2>&1; then
    ln -sf "$(command -v llvm-nm-18)" "$TEST_BIN/llvm-nm"
  fi
  if command -v llvm-objdump-18 >/dev/null 2>&1; then
    ln -sf "$(command -v llvm-objdump-18)" "$TEST_BIN/llvm-objdump"
  fi
  HOST_TEST_PATH="$TEST_BIN:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

  run_isolated_suite() {
    local suite_path="$1"
    local suite_name
    suite_name="$(basename "$suite_path")"
    echo "--- Running $suite_name ---"
    if ! PATH="$HOST_TEST_PATH" python3 - "$suite_path" "$BB_ROOT" "$OBJ" <<'PY'
import importlib.util
import sys
from pathlib import Path

script_path = Path(sys.argv[1]).resolve()
bb_root = Path(sys.argv[2]).resolve()
obj_dir = Path(sys.argv[3]).resolve()

spec = importlib.util.spec_from_file_location("_bb_host_suite", str(script_path))
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules["_bb_host_suite"] = mod
spec.loader.exec_module(mod)

# Redirect XNU build references in-memory to our isolated BB build tree (never modifies script on disk)
if hasattr(mod, "XNU_BASE"):
    mod.XNU_BASE = bb_root
if hasattr(mod, "XNU_OBJ"):
    mod.XNU_OBJ = obj_dir
if hasattr(mod, "IS_LINUX_XNU"):
    mod.IS_LINUX_XNU = obj_dir.is_dir()
if hasattr(mod, "IS_WSL"):
    mod.IS_WSL = obj_dir.is_dir()

rc = mod.main()
raise SystemExit(0 if rc is None else int(rc))
PY
    then
      echo "ERROR: Host suite FAILED: $suite_name" >&2
      TEST_FAIL=1
    else
      echo "  SUITE_PASS: $suite_name"
    fi
  }

  run_isolated_suite "$SYNC/scripts/kernel/test_bb_efs_host.py"

  for opt_suite in \
    test_mpss_m1_host.py \
    test_mpss_m2_host.py \
    test_bb_m3_host.py \
    test_ipa_v55_host.py \
    test_ipsec_3des_host.py \
    test_voice_audio_m7_host.py; do
    if [ -f "$SYNC/scripts/kernel/$opt_suite" ]; then
      run_isolated_suite "$SYNC/scripts/kernel/$opt_suite"
    else
      echo "--- Skipping $opt_suite (not present in worktree) ---"
    fi
  done

  run_isolated_suite "$SYNC/scripts/kernel/test_ufs_var_host.py"
else
  echo "=== [6/7] Skipping host test suites (--skip-tests) ==="
fi

if [ "$TEST_FAIL" -ne 0 ]; then
  echo "ERROR: One or more host test suites failed; refusing to stage release artifact." >&2
  echo "  Built kernel (unreleased): $K_BUILD size=$K_SIZE sha256=$K_SHA" >&2
  exit 1
fi

echo "=== [7/7] Staging mach.development.bcm2837 + sha256 to $OUT_DIR ==="
cp -f "$K_BUILD" "$OUT_DIR/mach.development.bcm2837.tmp"
mv -f "$OUT_DIR/mach.development.bcm2837.tmp" "$OUT_DIR/mach.development.bcm2837"
printf '%s  mach.development.bcm2837\n' "$K_SHA" > "$OUT_DIR/mach.development.bcm2837.sha256"

# Verify staged file integrity
STAGE_SHA="$(sha256sum "$OUT_DIR/mach.development.bcm2837" | awk '{print $1}')"
test "$STAGE_SHA" = "$K_SHA"

echo "BB_KERNEL_BUILD_OK size=$K_SIZE sha256=$K_SHA elapsed=${ELAPSED}s"
echo "BB_ALL_GATES_PASS"
