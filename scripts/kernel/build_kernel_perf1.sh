#!/bin/bash
# Isolated XNU-12377.121.6 full kernel build & verification pipeline for NX789J perf-trial1.
#
# Combines:
#   - Mainline t153 kernel baseline
#   - sys-optimizer Wave-1 (PSCI C4 idle patch, Oryon CPU profiles, TSENS fan coupling,
#     MiniIOMobileFramebuffer NT scanout + RT priority, quiet Wi-Fi/touch, fast init)
#   - sys-optimizer Wave-2 (RO APFS 0-udiv Fletcher-64, 4096 cache/omap, 256 KiB UFS data_max,
#     6-thread Oryon decompression pool)
#   - sys-optimizer Wave-3 (Oryon 6+2 single-pset Prime-aware scheduler, RedMagic fan init/quiesce,
#     governor dark-compute snap + boost floor + telemetry fix, 120 Hz adaptive fb stale-wait,
#     dark Wi-Fi 60s scan coalesce / 32ms idle / touch 12ms-200ms / buttons 100ms, VM 64 KiB preheat)
#   - gpu-tuner Phase G1 kernel K1-K6 (hakios_dada_gpu.c, RedwoodGPU.cpp)
#
# Hard isolation invariants:
#   - Runs strictly under /root/hakios-nx789j-sysopt/build (NEVER writes to /root/hakios-nx789j,
#     /root/hakios-nx789j-bb, or /root/hakios-nx789j-gpu).
#   - Reuses /root/hakios-nx789j/{clang-bin,sdk,host-bin,build-ath12k-nx789j/out/ath12k.o,
#     build-usbcdc/libNx789jUsbCdc.a,xnu-12377/.git,xnu-12377/BUILD/obj/SETUP} strictly READ-ONLY.
set -euo pipefail

RO_BASE="/root/hakios-nx789j"
PERF_ROOT="/root/hakios-nx789j-sysopt/build"
SYNC="/root/hakios-nx789j-sysopt/sync"
SOURCE_REPO=""
OUT_DIR="$PERF_ROOT/out"
CLEAN=0
SKIP_TESTS=0
SYNC_CHECK_ONLY=0
NO_AUTO_BACKFILL="${PERF1_NO_AUTO_BACKFILL:-0}"
JOBS="${PERF_JOBS:-$(nproc)}"
SCRIPT_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --clean) CLEAN=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --sync-check-only) SYNC_CHECK_ONLY=1; shift ;;
    --no-auto-backfill) NO_AUTO_BACKFILL=1; shift ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --sync-dir) SYNC="$2"; shift 2 ;;
    --source-repo) SOURCE_REPO="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --perf-root) PERF_ROOT="$2"; shift 2 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; exit 2 ;;
  esac
done

# Hard isolation guard: refuse any path overlapping RO / peer trees
for p in "$PERF_ROOT" "$SYNC" "$OUT_DIR"; do
  case "$p" in
    /root/hakios-nx789j|/root/hakios-nx789j/*|/root/hakios-nx789j-bb|/root/hakios-nx789j-bb/*|/root/hakios-nx789j-gpu|/root/hakios-nx789j-gpu/*)
      echo "FATAL: Refusing to write inside protected/peer tree: $p" >&2
      exit 99
      ;;
  esac
done

# Single source of truth for directories, key files, and host ASan+UBSan suites
# required inside $SYNC before step [6/7] (prevents partial sync false failures such
# as missing userland/cam3ad/* in test_cam_native_n1b_n2_host.py).
REQUIRED_SYNC_SUBDIRS=(
  "patches/xnu-12377"
  "usbcdc"
  "userland"
  "userland/cam3ad"
  "userland/redwood_thpd"
  "scripts/kernel"
  "scripts/gpu2"
  "scripts/pack"
  "scripts/host"
)

REQUIRED_SYNC_FILES=(
  "patches/apple-auth-store-v1-md.patch"
  "patches/xnu-12377/timebase-compat-32bit-w59.patch"
  "patches/xnu-12377/ram-expand-bootstrap-w81.patch"
  "userland/cam3ad/cam3ad_csl_shim.h"
  "userland/cam3ad/cam3ad_csl_shim.c"
  "userland/cam3ad/cam3ad_swreg.h"
  "userland/cam3ad/cam3ad_swreg.c"
  "userland/cam3ad/cam3ad_ipc.h"
  "userland/cam3ad/cam3ad_hwliq.h"
  "userland/cam3ad/cam3ad_hwliq.c"
  "userland/cam3ad/cam3ad_ofehwl.h"
  "userland/cam3ad/cam3ad_ofehwl.c"
  "userland/cam3ad/cam3ad_ipehwl.h"
  "userland/cam3ad/cam3ad_ipehwl.c"
  "userland/cam3ad/cam3ad_m2_cdm.c"
  "userland/cam3ad/cam3ad_main.c"
  "userland/cam3ad/bionic_elf.c"
  "userland/cam3ad/bionic_shims.c"
  "patches/xnu-12377/added/bsd/sys/nx789j_thp.h"
  "userland/redwood_thpd/redwood_thpd.c"
  "userland/redwood_thpd/thp_bionic_shims.h"
  "userland/redwood_thpd/thp_bionic_shims.c"
  "userland/redwood_thpd/redwood_thpd.entitlements"
  "userland/com.redwood.thpd.plist"
  "userland/cam3ad_client.h"
  "userland/cam3ad_client.c"
  "userland/camera_isp_spectra.h"
  "userland/camera_isp_spectra.c"
  "userland/hotd.c"
  "userland/init.c"
  "scripts/host/hot.py"
  "scripts/pack/pack_t155_full_platform.py"
)

HOST_SUITES=(
  scripts/kernel/test_sysopt_host.py
  scripts/kernel/test_sysopt_wave2_host.py
  scripts/kernel/test_sysopt_wave3_host.py
  scripts/kernel/test_sysopt_wave4_host.py
  scripts/kernel/test_sysopt_wave5_host.py
  scripts/kernel/test_sysopt_wave6_host.py
  scripts/kernel/test_sysopt_wave7_host.py
  scripts/kernel/test_sysopt_wave8_host.py
  scripts/kernel/test_sysopt_wave9_host.py
  scripts/kernel/test_audio_adsp_idle_host.py
  scripts/kernel/test_v22_usb_torch_idle_host.py
  scripts/kernel/test_v23_usb_battmgr_qmp_host.py
  scripts/kernel/test_p1_t124_host.py
  scripts/kernel/test_gpu_g9_host.py
  scripts/kernel/test_gpu_g11_host.py
  scripts/kernel/test_gpu_opt_g1_host.py
  scripts/kernel/test_gpu_boost_t130_host.py
  scripts/kernel/test_fb_m2_t132v5_host.py
  scripts/kernel/test_fan_t129_host.py
  scripts/gpu2/test_turnip_redwood_g1_host.py
  scripts/gpu2/test_metal_plugin_g1_host.py
  scripts/gpu2/test_gpu_g4_host.py
  scripts/kernel/test_cam_gdsc_host.py
  scripts/kernel/test_spectra_t141_host.py
  scripts/kernel/test_cam_t126_host.py
  scripts/kernel/test_cam3ad_t151_host.py
  scripts/kernel/test_cam_native_n1b_n2_host.py
  scripts/kernel/test_af_t153_host.py
  scripts/kernel/test_cam_ofehwl_host.py
  scripts/kernel/test_cam_ipehwl_host.py
  scripts/kernel/test_cam_spectra_exec_host.py
  scripts/kernel/test_iris_t135_host.py
  scripts/kernel/test_cam_video_slomo_host.py
  scripts/kernel/test_cam_multicam_modes_host.py
  scripts/kernel/test_bt_host.py
  scripts/kernel/test_audio_adv_host.py
  scripts/kernel/test_audiomxd_stub_host.py
  scripts/kernel/test_usb_drd_xhci_host.py
  scripts/kernel/test_nfc_nci_host.py
  scripts/kernel/test_gps_host.py
  scripts/kernel/test_fingerprint_host.py
  scripts/kernel/test_fp_persona_host.py
  scripts/kernel/test_bb_efs_host.py
  scripts/kernel/test_mpss_m1_host.py
  scripts/kernel/test_mpss_m2_host.py
  scripts/kernel/test_bb_m3_host.py
  scripts/kernel/test_ipa_v55_host.py
  scripts/kernel/test_ipsec_3des_host.py
  scripts/kernel/test_voice_audio_m7_host.py
  scripts/kernel/test_iris_venc_host.py
  scripts/kernel/test_cam_m2_dynamic_cdm_host.py
  scripts/kernel/test_keystore_passcode_host.py
  scripts/kernel/test_acm_passcode_host.py
  scripts/kernel/test_effaceable_storage_host.py
  scripts/kernel/test_bio_face_host.py
  scripts/kernel/test_store26_host.py
  scripts/kernel/test_ne26_host.py
  scripts/kernel/test_dualboot_hotd_pull_sync_ufs_host.py
  scripts/kernel/test_dualboot_wave30_pack_xpc_jb_ufs_host.py
  scripts/kernel/test_gpu_gles_accel_props_host.py
  scripts/kernel/test_hakios_scm_host.py
  scripts/kernel/test_hakios_fairplay_core_host.py
  scripts/kernel/test_sysopt_w46_host.py
  scripts/kernel/test_sysopt_w47_host.py
  scripts/kernel/test_sysopt_w48_host.py
  scripts/kernel/test_sysopt_w49_host.py
  scripts/kernel/test_sysopt_w50_host.py
  scripts/kernel/test_sysopt_w51_host.py
  scripts/kernel/test_sysopt_w52_host.py
  scripts/kernel/test_sysopt_w53_wifi_rddm_host.py
  scripts/kernel/test_sysopt_w54_gpu_host.py
  scripts/kernel/test_sysopt_v77_gpu_host.py
  scripts/kernel/test_sysopt_v78_gpu_wave2.py
  scripts/kernel/test_nx789j_thp_gsi_host.py
  scripts/kernel/test_redwood_thpd_host.py
  scripts/kernel/test_timebase_compat_host.py
  scripts/kernel/test_wifi_datapath_w60_host.py
  scripts/kernel/test_ufs_native_jetsam_w61_host.py
  scripts/kernel/test_battery_bypass_w62_host.py
  scripts/kernel/test_audio_smartpa_lowlat_w63_host.py
  scripts/kernel/test_haptic_t128_host.py
  scripts/kernel/test_haptic_parity_w64_host.py
  scripts/kernel/test_display_parity_w65_host.py
  scripts/kernel/test_therm_bg_parity_w66_host.py
  scripts/kernel/test_gpu_ledger_oom_w67_host.py
  scripts/kernel/test_usb_recover_wuwa_w68_host.py
  scripts/kernel/test_wake_touch_guard_w70_host.py
  scripts/kernel/test_ufs_link_guard_w71_host.py
  scripts/kernel/test_game_pace_w73_host.py
  scripts/kernel/test_gpu_hang_selfheal_host.py
)

copy_missing_tree() {
  local src_tree="${1%/}"
  local dst_tree="${2%/}"
  local copied=0
  mkdir -p "$dst_tree"
  while IFS= read -r -d '' src_item; do
    local rel="${src_item#"$src_tree"/}"
    [ -n "$rel" ] || continue
    local dst_item="$dst_tree/$rel"
    if [ -d "$src_item" ] && [ ! -L "$src_item" ]; then
      mkdir -p "$dst_item"
    elif [ ! -e "$dst_item" ] && [ ! -L "$dst_item" ]; then
      mkdir -p "$(dirname "$dst_item")"
      cp -a "$src_item" "$dst_item"
      copied=$((copied + 1))
    fi
  done < <(find "$src_tree" -mindepth 1 -print0)
  printf '%d' "$copied"
}

sync_required_host_test_trees() {
  mkdir -p "$SYNC"
  local sync_real
  sync_real="$(realpath -m "$SYNC")"

  if [ -n "$SOURCE_REPO" ]; then
    if [ ! -d "$SOURCE_REPO" ]; then
      echo "ERROR: --source-repo does not exist: $SOURCE_REPO" >&2
      exit 2
    fi
    local src_real
    src_real="$(realpath -m "$SOURCE_REPO")"
    if [ "$src_real" != "$sync_real" ]; then
      local rel
      for rel in patches usbcdc userland scripts/kernel scripts/gpu2 scripts/pack scripts/host; do
        if [ -d "$SOURCE_REPO/$rel" ]; then
          mkdir -p "$SYNC/$rel"
          cp -a "$SOURCE_REPO/$rel/." "$SYNC/$rel/"
        fi
      done
      echo "  SYNC_SOURCE_REPO: synchronized required subtrees from $SOURCE_REPO -> $SYNC"
    fi
    return 0
  fi

  if [ "$NO_AUTO_BACKFILL" -eq 1 ]; then
    return 0
  fi

  # Auto-backfill missing subtrees/files from script checkout or default sync tree
  # without clobbering any file already staged inside $SYNC.
  local -a candidates=()
  local cand cand_real
  for cand in "$SCRIPT_REPO_ROOT" "/root/hakios-nx789j-sysopt/sync"; do
    [ -d "$cand" ] || continue
    cand_real="$(realpath -m "$cand")"
    [ "$cand_real" = "$sync_real" ] && continue
    candidates+=("$cand")
  done
  [ "${#candidates[@]}" -gt 0 ] || return 0

  local backfilled=0
  local rel n
  for rel in "${REQUIRED_SYNC_SUBDIRS[@]}" "patches/gpu" "patches/gpu2"; do
    for cand in "${candidates[@]}"; do
      if [ -d "$cand/$rel" ]; then
        if [ ! -d "$SYNC/$rel" ]; then
          mkdir -p "$SYNC/$rel"
          cp -a "$cand/$rel/." "$SYNC/$rel/"
          backfilled=$((backfilled + 1))
          echo "  SYNC_BACKFILL_DIR: $rel <- $cand/$rel"
        elif [ "$rel" = "userland/cam3ad" ] || [ "$rel" = "userland" ] || [ "$rel" = "scripts/kernel" ] || [ "$rel" = "scripts/gpu2" ]; then
          n="$(copy_missing_tree "$cand/$rel" "$SYNC/$rel")"
          if [ "$n" -gt 0 ]; then
            backfilled=$((backfilled + n))
            echo "  SYNC_BACKFILL_FILES: $rel (+$n missing entries) <- $cand/$rel"
          fi
        fi
        break
      fi
    done
  done

  for rel in "${REQUIRED_SYNC_FILES[@]}" "${HOST_SUITES[@]}"; do
    [ -e "$SYNC/$rel" ] && continue
    for cand in "${candidates[@]}"; do
      if [ -e "$cand/$rel" ]; then
        mkdir -p "$(dirname "$SYNC/$rel")"
        cp -a "$cand/$rel" "$SYNC/$rel"
        backfilled=$((backfilled + 1))
        echo "  SYNC_BACKFILL_FILE: $rel <- $cand/$rel"
        break
      fi
    done
  done
  if [ "$backfilled" -gt 0 ]; then
    echo "  SYNC_BACKFILL_DONE: filled $backfilled missing item(s) in $SYNC"
  fi
}

verify_host_test_sync_preflight() {
  local -a missing=()
  local rel
  for rel in "${REQUIRED_SYNC_SUBDIRS[@]}"; do
    [ -d "$SYNC/$rel" ] || missing+=("$rel/")
  done
  for rel in "${REQUIRED_SYNC_FILES[@]}"; do
    [ -f "$SYNC/$rel" ] || missing+=("$rel")
  done
  for rel in "${HOST_SUITES[@]}"; do
    [ -f "$SYNC/$rel" ] || missing+=("$rel")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "ERROR: Incomplete \$SYNC tree for [6/7] host tests ($SYNC): ${#missing[@]} missing item(s):" >&2
    for rel in "${missing[@]}"; do
      echo "  MISSING: $rel" >&2
    done
    echo "HINT: Re-run with --source-repo <full-repo-dir> or sync userland/cam3ad and scripts/* into $SYNC" >&2
    exit 1
  fi
  echo "  SYNC_PREFLIGHT_OK: subdirs=${#REQUIRED_SYNC_SUBDIRS[@]} key_files=${#REQUIRED_SYNC_FILES[@]} suites=${#HOST_SUITES[@]}"
}

sync_required_host_test_trees
if [ "$SYNC_CHECK_ONLY" -eq 1 ]; then
  verify_host_test_sync_preflight
  echo "PERF1_SYNC_PREFLIGHT_OK sync=$SYNC subdirs=${#REQUIRED_SYNC_SUBDIRS[@]} files=${#REQUIRED_SYNC_FILES[@]} suites=${#HOST_SUITES[@]}"
  exit 0
fi
if [ "$SKIP_TESTS" -eq 0 ]; then
  verify_host_test_sync_preflight
fi

XNU="$PERF_ROOT/xnu-12377"
STAGE="$PERF_ROOT/stage"
OBJ="$XNU/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"
LOG="$PERF_ROOT/xnu-build-perf1.log"
HDR_LOG="$PERF_ROOT/xnu-exporthdrs-perf1.log"
SRC="$SYNC/patches/xnu-12377"

SDK="$RO_BASE/sdk/iPhoneOS.xnu.sdk"
ATH12K_OBJ="$RO_BASE/build-ath12k-nx789j/out/ath12k.o"
USBCDC_LIB="$RO_BASE/build-usbcdc/libNx789jUsbCdc.a"
REF_GIT="$RO_BASE/xnu-12377/.git"
RO_SENTINEL="$RO_BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"

PRE_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "=== [0/7] RO Sentinel (pre): $PRE_SENTINEL ==="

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
  "$SRC/psci-idle-cpu-sysopt.patch" \
  "$SRC/sysopt-wave3-sched-vm.patch" \
  "$SRC/pmap-splash-normal-nc-g10.patch" \
  "$SRC/skywalk-traffic-rule-na-null.patch" \
  "$SRC/exit-trace-diag.patch" \
  "$SRC/csops-teamid-entitlement-fallback.patch" \
  "$SRC/vfs-hide-jb-apps.patch" \
  "$SRC/vm-apple-protect-decrypt-err.patch" \
  "$SRC/timebase-compat-32bit-w59.patch" \
  "$SRC/ram-expand-bootstrap-w81.patch" \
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

mkdir -p "$PERF_ROOT" "$OUT_DIR"

TRACKED_PATCHES=(
  xnu-12377-nx789j.patch
  exec-inject-4k-v31.patch
  csops-entitlements-blob-t59.patch
  oskext-no-iokitdaemon-t63.patch
  cjk-fonts-vfs-redirect-t90.patch
  cjk-fonts-hvgl-realpath-v30.patch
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
  psci-idle-cpu-sysopt.patch
  sysopt-wave3-sched-vm.patch
  arm64-ssbs-ccidx-w50.patch
  arm64-perf-w51.patch
  cpumon-bg-fatal-w56.patch
)

PATCH_FP="$(
  for pf in "${TRACKED_PATCHES[@]}"; do
    sha256sum "$SRC/$pf"
  done | sha256sum | awk '{print $1}'
)"
STAMP_FILE="$XNU/.perf1_base_patches.sha256"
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
  echo "=== [1/7] Assembling clean xnu-12377.121.6 tree from RO git archive + mainline & sysopt patches (--fuzz=0) ==="
  rm -rf "$XNU"
  mkdir -p "$XNU"
  UPSTREAM_HEAD="$(git --git-dir="$REF_GIT" rev-parse --short HEAD)"
  echo "  Upstream archive commit: $UPSTREAM_HEAD"
  git --git-dir="$REF_GIT" archive HEAD | tar -xf - -C "$XNU"

  for pf in \
    xnu-12377-nx789j.patch \
    exec-inject-4k-v31.patch \
    csops-entitlements-blob-t59.patch \
    oskext-no-iokitdaemon-t63.patch \
    cjk-fonts-vfs-redirect-t90.patch \
    cjk-fonts-hvgl-realpath-v30.patch \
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
    ipsec-esp-null-guard-bb.patch \
    psci-idle-cpu-sysopt.patch \
    sysopt-wave3-sched-vm.patch \
    pmap-splash-normal-nc-g10.patch \
    skywalk-traffic-rule-na-null.patch \
    exit-trace-diag.patch \
    csops-teamid-entitlement-fallback.patch \
    vfs-hide-jb-apps.patch \
    vm-apple-protect-decrypt-err.patch \
    sched-w46-upmigrate.patch \
    arm64-ssbs-ccidx-w50.patch \
    arm64-perf-w51.patch \
    cpumon-bg-fatal-w56.patch \
    timebase-compat-32bit-w59.patch \
    ram-expand-bootstrap-w81.patch; do
    echo "  Applying $pf (--fuzz=0)"
    patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/$pf"
  done

  # Selective tracked-file hunks from mixed patches + bsd/conf/files & iokit/conf/files registration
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

with tempfile.TemporaryDirectory(prefix="perf1_tracked_hunks_") as td:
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
    ("bsd/dev/redwood_gps.c\tstandard\n", "bsd/dev/hakios_fairplay.c\tstandard\n"),
]
for anchor, entry in ordered_bsd:
    if entry not in txt:
        assert anchor in txt, f"Anchor not found in bsd/conf/files: {anchor!r}"
        txt = txt.replace(anchor, anchor + entry, 1)
bsd_files.write_text(txt, encoding="utf-8")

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
if "iokit/Kernel/MiniAppleCredentialManager.cpp" not in itxt:
    needle = "iokit/Kernel/MiniAppleKeyStore.cpp\t\t\toptional iokitcpp\n"
    assert needle in itxt, "MiniAppleKeyStore.cpp anchor not found in iokit/conf/files"
    itxt = itxt.replace(needle, needle + "iokit/Kernel/MiniAppleCredentialManager.cpp\t\toptional iokitcpp\n", 1)
    changed_iokit = True
if "iokit/Kernel/MiniAppleEffaceableStorage.cpp" not in itxt:
    needle = "iokit/Kernel/MiniAppleKeyStore.cpp\t\t\toptional iokitcpp\n"
    assert needle in itxt, "MiniAppleKeyStore.cpp anchor not found in iokit/conf/files"
    itxt = itxt.replace(needle, needle + "iokit/Kernel/MiniAppleEffaceableStorage.cpp\t\toptional iokitcpp\n", 1)
    changed_iokit = True
if changed_iokit:
    iokit_files.write_text(itxt, encoding="utf-8")
PY

  printf '%s\n' "$PATCH_FP" > "$STAMP_FILE"
  NEED_RECONF=1
else
  echo "=== [1/7] Reusing initialized $XNU (base patch fingerprint matches) ==="
fi

# Idempotently ensure MiniAppleCredentialManager.cpp & MiniAppleEffaceableStorage.cpp are registered even on incremental cached XNU trees
if ! grep -q "iokit/Kernel/MiniAppleCredentialManager.cpp" "$XNU/iokit/conf/files" || \
   ! grep -q "iokit/Kernel/MiniAppleEffaceableStorage.cpp" "$XNU/iokit/conf/files"; then
  python3 - "$XNU/iokit/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
itxt = p.read_text(encoding="utf-8")
needle = "iokit/Kernel/MiniAppleKeyStore.cpp\t\t\toptional iokitcpp\n"
assert needle in itxt, "MiniAppleKeyStore.cpp anchor not found in iokit/conf/files"
for extra in (
    "iokit/Kernel/MiniAppleCredentialManager.cpp\t\toptional iokitcpp\n",
    "iokit/Kernel/MiniAppleEffaceableStorage.cpp\t\toptional iokitcpp\n",
):
    if extra.split("\t", 1)[0] not in itxt:
        itxt = itxt.replace(needle, needle + extra, 1)
p.write_text(itxt, encoding="utf-8")
PY
  NEED_RECONF=1
fi

# Idempotently apply GPU G10 pmap splash Normal-NC patch without invalidating cached XNU objects
if ! grep -q "hakios_splash_nc_lo" "$XNU/osfmk/arm/pmap/pmap.c"; then
  echo "  Applying pmap-splash-normal-nc-g10.patch (--fuzz=0) to osfmk/arm/pmap/pmap.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/pmap-splash-normal-nc-g10.patch"
fi

# Idempotently apply Skywalk traffic rule NA(ifp) NULL guard (VoLTE pdp_ip1 call panic fix)
if ! grep -q "NA(ifp) == NULL || NA(ifp)->nifna_netif == NULL" "$XNU/bsd/skywalk/nexus/nexus_traffic_rule_inet.c" || \
   ! grep -q "NA(ifp) == NULL || NA(ifp)->nifna_netif == NULL" "$XNU/bsd/skywalk/nexus/nexus_traffic_rule_eth.c"; then
  echo "  Applying skywalk-traffic-rule-na-null.patch (--fuzz=0) to nexus_traffic_rule_{inet,eth}.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/skywalk-traffic-rule-na-null.patch"
fi

# Idempotently apply read-only WeChat voluntary exit(2) caller attribution trace
if ! grep -q "hk_exit_trace(" "$XNU/bsd/kern/kern_exit.c"; then
  echo "  Applying exit-trace-diag.patch (--fuzz=0) to bsd/kern/kern_exit.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/exit-trace-diag.patch"
fi

# Idempotently apply CS_OPS_TEAMID embedded-entitlement fallback for non-platform third-party apps
if ! grep -q "miniamfi_copy_teamid(" "$XNU/bsd/kern/kern_proc.c"; then
  echo "  Applying csops-teamid-entitlement-fallback.patch (--fuzz=0) to bsd/kern/kern_proc.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/csops-teamid-entitlement-fallback.patch"
fi

# Idempotently hide jailbreak/bootstrap paths & /redwood/bindfs mounts from App Store third-party apps
if ! grep -q "rw_minimac_jb_diag_namei(vfs_context_proc(cnp->cn_context), cnp->cn_pnbuf, 2)" "$XNU/bsd/vfs/vfs_lookup.c" || \
   ! grep -q "64-bit getfsstat64" "$XNU/bsd/vfs/vfs_syscalls.c" || \
   ! grep -q "hakios Wave 57e" "$XNU/bsd/vfs/vfs_syscalls.c"; then
  if ! grep -q "rw_minimac_jb_diag_namei(vfs_context_proc(cnp->cn_context), cnp->cn_pnbuf, 2)" "$XNU/bsd/vfs/vfs_lookup.c"; then
    echo "  Refreshing bsd/vfs/vfs_lookup.c from RO git archive before applying updated vfs-hide-jb-apps.patch"
    git --git-dir="$REF_GIT" show HEAD:bsd/vfs/vfs_lookup.c > "$XNU/bsd/vfs/vfs_lookup.c"
    python3 - "$SRC" "$XNU" <<'PY'
import subprocess, sys, tempfile
from pathlib import Path
src_dir, xnu = Path(sys.argv[1]), Path(sys.argv[2])
for pname in ("cjk-fonts-vfs-redirect-t90.patch", "cjk-fonts-hvgl-realpath-v30.patch", "vfs-hide-jb-apps.patch"):
    lines = (src_dir / pname).read_text(encoding="utf-8").splitlines(keepends=True)
    out = []
    keep = False
    for ln in lines:
        if ln.startswith("diff ") or (ln.startswith("--- a/") and (not out or not out[-1].startswith("diff "))):
            keep = ("bsd/vfs/vfs_lookup.c" in ln)
        if keep:
            out.append(ln)
    if out:
        with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False, encoding="utf-8") as tf:
            tf.writelines(out)
            tp = tf.name
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", tp], check=True)
        Path(tp).unlink()
PY
  fi
  if ! grep -q "getfsstat64" "$XNU/bsd/vfs/vfs_syscalls.c" || ! grep -q "64-bit getfsstat64" "$XNU/bsd/vfs/vfs_syscalls.c" || ! grep -q "hakios Wave 57e" "$XNU/bsd/vfs/vfs_syscalls.c"; then
    echo "  Refreshing bsd/vfs/vfs_syscalls.c from RO git archive before applying vfs-hide-jb-apps.patch & app-stock-parity-w57d.patch"
    git --git-dir="$REF_GIT" show HEAD:bsd/vfs/vfs_syscalls.c > "$XNU/bsd/vfs/vfs_syscalls.c"
    python3 - "$SRC" "$XNU" <<'PY'
import subprocess, sys, tempfile
from pathlib import Path
src_dir, xnu = Path(sys.argv[1]), Path(sys.argv[2])
for pname in ("xnu-12377-nx789j.patch", "native-union-root-checkdirs.patch", "vfs-hide-jb-apps.patch", "app-stock-parity-w57d.patch"):
    lines = (src_dir / pname).read_text(encoding="utf-8").splitlines(keepends=True)
    out = []
    keep = False
    for ln in lines:
        if ln.startswith("diff ") or (ln.startswith("--- a/") and (not out or not out[-1].startswith("diff "))):
            keep = ("bsd/vfs/vfs_syscalls.c" in ln)
        if keep:
            out.append(ln)
    if out:
        with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False, encoding="utf-8") as tf:
            tf.writelines(out)
            tp = tf.name
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", tp], check=True)
        Path(tp).unlink()
PY
  fi
fi

# Idempotently apply Wave 57c/57d/57e stock iOS App Store kernel parity (secure_kernel, version/osrelease/osbuildconfig/osvariant_status, CS_OPS_STATUS)
if ! grep -q "sysctl_kern_secure_kernel" "$XNU/bsd/vm/vm_unix.c" || \
   ! grep -q "osvariant_status_parity_w57d" "$XNU/bsd/kern/kern_sysctl.c" || \
   ! grep -q "CS_ENTITLEMENTS_VALIDATED" "$XNU/bsd/kern/kern_proc.c"; then
  if grep -q "sysctl_kern_secure_kernel" "$XNU/bsd/vm/vm_unix.c"; then
    git --git-dir="$REF_GIT" show HEAD:bsd/kern/kern_sysctl.c > "$XNU/bsd/kern/kern_sysctl.c"
    git --git-dir="$REF_GIT" show HEAD:bsd/kern/kern_proc.c > "$XNU/bsd/kern/kern_proc.c"
    python3 - "$SRC" "$XNU" <<'PY'
import subprocess, sys, tempfile
from pathlib import Path
src_dir, xnu = Path(sys.argv[1]), Path(sys.argv[2])
for target_file, patch_list in (
    ("bsd/kern/kern_sysctl.c", ("arm64-perf-w51.patch", "app-stock-parity-w57c.patch")),
    ("bsd/kern/kern_proc.c", ("csops-entitlements-blob-t59.patch", "csops-teamid-entitlement-fallback.patch", "app-stock-parity-w57c.patch")),
):
    for pname in patch_list:
        lines = (src_dir / pname).read_text(encoding="utf-8").splitlines(keepends=True)
        out = []
        keep = False
        for ln in lines:
            if ln.startswith("diff ") or (ln.startswith("--- a/") and (not out or not out[-1].startswith("diff "))):
                keep = (target_file in ln)
            if keep:
                out.append(ln)
        if out:
            with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False, encoding="utf-8") as tf:
                tf.writelines(out)
                tp = tf.name
            subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", tp], check=True)
            Path(tp).unlink()
PY
  else
    echo "  Applying app-stock-parity-w57c.patch (--fuzz=0) to vm_unix.c / kern_sysctl.c / kern_proc.c"
    patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/app-stock-parity-w57c.patch"
  fi
fi

# Idempotently apply Wave 57d/57e/84 stock iOS parity (non-SME cpufamily, brand_string, safe writable-BSS runtime systrace)
if ! grep -q "CPUFAMILY_ARM_COLL" "$XNU/bsd/kern/kern_mib.c" || \
   grep -q "CPUFAMILY_ARM_TILOS" "$XNU/bsd/kern/kern_mib.c" || \
   ! grep -q "stock_brand" "$XNU/bsd/dev/arm64/sysctl.c" || \
   ! grep -q "systrace_path_is_noise" "$XNU/bsd/dev/arm/systemcalls.c" || \
   ! grep -q "systrace_rt_level, __ATOMIC_RELAXED) != 0" "$XNU/bsd/dev/arm/systemcalls.c"; then
  echo "  Refreshing kern_mib.c / arm64/sysctl.c / systemcalls.c before applying app-stock-parity-w57d.patch"
  git --git-dir="$REF_GIT" show HEAD:bsd/kern/kern_mib.c > "$XNU/bsd/kern/kern_mib.c"
  git --git-dir="$REF_GIT" show HEAD:bsd/dev/arm64/sysctl.c > "$XNU/bsd/dev/arm64/sysctl.c"
  git --git-dir="$REF_GIT" show HEAD:bsd/dev/arm/systemcalls.c > "$XNU/bsd/dev/arm/systemcalls.c"
  python3 - "$SRC" "$XNU" <<'PY'
import subprocess, sys, tempfile
from pathlib import Path
src_dir, xnu = Path(sys.argv[1]), Path(sys.argv[2])
for target_file, patch_list in (
    ("bsd/kern/kern_mib.c", ("app-stock-parity-w57d.patch",)),
    ("bsd/dev/arm64/sysctl.c", ("app-stock-parity-w57d.patch",)),
    ("bsd/dev/arm/systemcalls.c", ("xnu-12377-nx789j.patch", "app-stock-parity-w57d.patch")),
):
    for pname in patch_list:
        lines = (src_dir / pname).read_text(encoding="utf-8").splitlines(keepends=True)
        out = []
        keep = False
        for ln in lines:
            if ln.startswith("diff ") or (ln.startswith("--- a/") and (not out or not out[-1].startswith("diff "))):
                keep = (target_file in ln)
            if keep:
                out.append(ln)
        if out:
            with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False, encoding="utf-8") as tf:
                tf.writelines(out)
                tp = tf.name
            subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", tp], check=True)
            Path(tp).unlink()
PY
fi

# Idempotently honor KERN_MEMORY_ERROR as fatal fault (SIGBUS) in apple_protect_pager_data_request
if ! grep -q "ret == KERN_MEMORY_ERROR" "$XNU/osfmk/vm/vm_apple_protect.c"; then
  echo "  Applying vm-apple-protect-decrypt-err.patch (--fuzz=0) to osfmk/vm/vm_apple_protect.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/vm-apple-protect-decrypt-err.patch"
fi

# Idempotently apply Wave-59 per-process 32-bit mach_timebase_info compat hook in osfmk/kern/clock.c
if ! grep -q "nx789j_timebase_info_compat(" "$XNU/osfmk/kern/clock.c"; then
  echo "  Applying timebase-compat-32bit-w59.patch (--fuzz=0) to osfmk/kern/clock.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/timebase-compat-32bit-w59.patch"
fi

# Idempotently apply Wave-81 4K bootstrap page-table pool expansion (20 -> 40 pages, 160 KiB, + bounds guard)
# & stock iPhone dedicated 64 GiB kernel heap KVA aperture [0xffffffe0_0000_0000, 0xfffffff0_0000_0000)
if ! grep -q "BOOTSTRAP_TABLE_BYTES" "$XNU/osfmk/arm64/genassym.c" || \
   ! grep -q "Lbootstrap_tables_exhausted" "$XNU/osfmk/arm64/start.s" || \
   ! grep -q "ARM_PGBYTES \* 40" "$XNU/osfmk/arm/pmap/pmap.h" || \
   ! grep -q "Wave-81: match stock iPhone KVA layout" "$XNU/osfmk/arm/pmap/pmap.h" || \
   ! grep -q "Wave-81: align with stock iPhone (KTRR) KVA layout" "$XNU/osfmk/arm/pmap/pmap.c" || \
   ! grep -q "pages_used \* ARM_PGBYTES > BOOTSTRAP_TABLE_SIZE" "$XNU/osfmk/arm64/arm_vm_init.c" || \
   ! grep -q "Wave-81: populate L1->L2 tables for dedicated 64 GiB heap" "$XNU/osfmk/arm64/arm_vm_init.c"; then
  echo "  Refreshing pmap.h / pmap.c / genassym.c / start.s / arm_vm_init.c before applying ram-expand-bootstrap-w81.patch"
  for rf in osfmk/arm/pmap/pmap.h osfmk/arm/pmap/pmap.c osfmk/arm64/genassym.c osfmk/arm64/start.s osfmk/arm64/arm_vm_init.c; do
    git --git-dir="$REF_GIT" show "HEAD:$rf" > "$XNU/$rf"
  done
  python3 - "$SRC" "$XNU" <<'PY'
import subprocess, sys, tempfile
from pathlib import Path
src_dir, xnu = Path(sys.argv[1]), Path(sys.argv[2])
targets = {
    "osfmk/arm/pmap/pmap.h",
    "osfmk/arm/pmap/pmap.c",
    "osfmk/arm64/genassym.c",
    "osfmk/arm64/start.s",
    "osfmk/arm64/arm_vm_init.c",
}
for pname in (
    "xnu-12377-nx789j.patch",
    "pmap-splash-normal-nc-g10.patch",
    "arm64-ssbs-ccidx-w50.patch",
    "arm64-perf-w51.patch",
    "ram-expand-bootstrap-w81.patch",
):
    pp = src_dir / pname
    if not pp.is_file():
        continue
    lines = pp.read_text(encoding="utf-8").splitlines(keepends=True)
    out, cur, cur_file = [], [], None
    def flush():
        if cur and cur_file in targets:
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
    if out:
        with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False, encoding="utf-8") as tf:
            tf.writelines(out)
            tp = tf.name
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", tp], check=True)
        Path(tp).unlink()
PY
fi

# Idempotently apply Wave-46 AST_QUANTUM Perf->Prime compute-burst upmigration & base_pri QoS hook
if ! grep -q "int hakios_pri =" "$XNU/osfmk/kern/sched_prim.c"; then
  if grep -q "hakios_should_migrate_perf_to_prime" "$XNU/osfmk/kern/sched_prim.c"; then
    echo "  Refreshing osfmk/kern/sched_prim.c from RO git archive before applying updated sched-w46-upmigrate.patch"
    git --git-dir="$REF_GIT" show HEAD:osfmk/kern/sched_prim.c > "$XNU/osfmk/kern/sched_prim.c"
    python3 - "$SRC" "$XNU" <<'PY'
import subprocess, sys, tempfile
from pathlib import Path
src_dir, xnu = Path(sys.argv[1]), Path(sys.argv[2])
for pname in ("xnu-12377-nx789j.patch", "sysopt-wave3-sched-vm.patch"):
    lines = (src_dir / pname).read_text(encoding="utf-8").splitlines(keepends=True)
    out = []
    keep = False
    for ln in lines:
        if ln.startswith("diff "):
            keep = "osfmk/kern/sched_prim.c" in ln
        if keep:
            out.append(ln)
    if not out:
        continue
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as f:
        f.write("".join(out))
        hp = f.name
    subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(xnu), "-i", hp], check=True)
    Path(hp).unlink(missing_ok=True)
PY
  fi
  echo "  Applying sched-w46-upmigrate.patch (--fuzz=0) to osfmk/kern/sched_prim.c"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/sched-w46-upmigrate.patch"
fi

# Idempotently apply Phase 1 bsd/conf/files hooks (p1-usb-nfc-hooks.patch --fuzz=0 + redwood_fingerprint.c)
# without invalidating the cached XNU object tree when base patches already match.
if ! grep -q "bsd/dev/redwood_usb_drd.c" "$XNU/bsd/conf/files"; then
  echo "  Applying p1-usb-nfc-hooks.patch (--fuzz=0) to bsd/conf/files"
  patch -p1 --fuzz=0 -s -d "$XNU" -i "$SRC/p1-usb-nfc-hooks.patch"
  NEED_RECONF=1
fi
if ! grep -q "bsd/dev/redwood_fingerprint.c" "$XNU/bsd/conf/files"; then
  echo "  Registering bsd/dev/redwood_fingerprint.c in bsd/conf/files"
  python3 - "$XNU/bsd/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
anchor = "bsd/dev/redwood_gps.c\tstandard\n"
entry = "bsd/dev/redwood_fingerprint.c\tstandard\n"
assert anchor in txt, "redwood_gps.c anchor not found in bsd/conf/files"
p.write_text(txt.replace(anchor, anchor + entry, 1), encoding="utf-8")
PY
  NEED_RECONF=1
fi
if ! grep -q "bsd/dev/hakios_fairplay.c" "$XNU/bsd/conf/files"; then
  echo "  Registering bsd/dev/hakios_fairplay.c in bsd/conf/files"
  python3 - "$XNU/bsd/conf/files" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
anchor = "bsd/dev/redwood_gps.c\tstandard\n"
entry = "bsd/dev/hakios_fairplay.c\tstandard\n"
assert anchor in txt, "redwood_gps.c anchor not found in bsd/conf/files"
p.write_text(txt.replace(anchor, anchor + entry, 1), encoding="utf-8")
PY
  NEED_RECONF=1
fi
if [ -f "$OBJ/bsd/DEVELOPMENT/Makefile" ]; then
  if ! grep -q "redwood_usb_drd" "$OBJ/bsd/DEVELOPMENT/Makefile" || ! grep -q "redwood_fingerprint" "$OBJ/bsd/DEVELOPMENT/Makefile" || ! grep -q "hakios_fairplay" "$OBJ/bsd/DEVELOPMENT/Makefile"; then
    NEED_RECONF=1
  fi
fi

# Build isolated libNx789jUsbCdc.a from $SYNC/usbcdc (includes Phase U1 DRD suspend/resume hooks)
PERF_USBCDC_DIR="$PERF_ROOT/build-usbcdc"
PERF_USBCDC_LIB="$PERF_USBCDC_DIR/libNx789jUsbCdc.a"
if [ -d "$SYNC/usbcdc" ]; then
  USBCDC_FP="$(find "$SYNC/usbcdc" -type f \( -name '*.c' -o -name '*.h' \) | sort | xargs sha256sum | sha256sum | awk '{print $1}')"
  USBCDC_STAMP="$PERF_USBCDC_DIR/.usbcdc.sha256"
  if [ "$CLEAN" -eq 1 ] || [ ! -s "$PERF_USBCDC_LIB" ] || [ "$(cat "$USBCDC_STAMP" 2>/dev/null || true)" != "$USBCDC_FP" ]; then
    echo "=== [1b/7] Building isolated libNx789jUsbCdc.a from $SYNC/usbcdc ==="
    python3 - "$RO_BASE" "$XNU" "$SYNC/usbcdc" "$PERF_USBCDC_DIR" <<'PY'
import json, os, shutil, struct, subprocess, sys
from pathlib import Path

ro_base = Path(sys.argv[1])
xnu = Path(sys.argv[2])
mod = Path(sys.argv[3])
out_dir = Path(sys.argv[4])
out_dir.mkdir(parents=True, exist_ok=True)

c_record = xnu / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/startup.o.json"
if not c_record.is_file():
    c_record = ro_base / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/startup.o.json"
assert c_record.is_file(), f"Missing startup.o.json: {c_record}"

raw = c_record.read_text(encoding="utf-8")
rec = json.loads(raw[: raw.find("}") + 1])
orig_args = rec["arguments"]
cxx_only = (
    "-fapple-kext", "-fno-rtti", "-fno-exceptions", "-fno-threadsafe-statics",
    "-fcxx-modules", "-fvisibility-inlines-hidden", "-fsized-deallocation",
    "-fno-c++-static-destructors", "-fc++-static-destructors=none",
)

def build_cmd(src: Path, obj: Path) -> list[str]:
    cmd = [orig_args[0]]
    skip_next = False
    for i, arg in enumerate(orig_args):
        if skip_next:
            skip_next = False
            continue
        if i == 0:
            continue
        if arg in ("-xc", "-xc++", "-w"):
            continue
        if arg in ("-x", "-o"):
            skip_next = True
            continue
        if arg == "-Xclang" and i + 1 < len(orig_args) and orig_args[i + 1].startswith("-W") and not orig_args[i + 1].startswith("-Wno-"):
            skip_next = True
            continue
        if (arg.startswith("-W") and not arg.startswith("-Wno-")) or arg == rec["file"] or arg == rec["output"] or arg.startswith("-fsanitize"):
            continue
        if arg in cxx_only or arg.startswith(("-std=", "-stdlib=", "--driver-mode=", "--ld-path=")):
            continue
        cmd.append(arg)
    cmd[1:1] = ["--driver-mode=gcc", "-x", "c", "-std=gnu11", "-ffreestanding"]
    for inc in (mod, mod / "include", mod / "soc", mod / "usb", mod / "kernel", xnu / "osfmk"):
        cmd.extend(["-I", str(inc)])
    cmd.extend([
        '-DQUD_SOC_HEADER="soc/Sm8750.h"',
        "-DXNU_QCOM_USB_DEBUG=1",
        "-DQUD_LOADER_RETURN_REBOOT=1",
        "-mgeneral-regs-only",
        "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-parameter",
        "-Wno-missing-include-dirs",
        "-Wno-missing-field-initializers",
        "-Wno-missing-designated-field-initializers",
        str(src), "-o", str(obj),
    ])
    return cmd

def audit_macho(obj: Path) -> None:
    data = obj.read_bytes()
    magic, cpu, subtype, kind, count, _ = struct.unpack_from("<6I", data)
    assert (magic, cpu, subtype, kind) == (0xfeedfacf, 0x100000c, 0x80000002, 1), f"Bad Mach-O in {obj}"
    off = 32
    dep = None
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", data, off)
        if cmd == 0x32:
            dep = struct.unpack_from("<II", data, off + 8)
        off += length
    assert dep == (2, 0x1a0000), f"Bad deployment {dep} in {obj}"

sources = [
    mod / "soc/QcomUsbPrepare.c",
    mod / "soc/QcomUsbQualify.c",
    mod / "soc/QcomUsbBypass.c",
    mod / "soc/QcomUsbDmaDomain.c",
    mod / "soc/QcomSm8750Phy.c",
    mod / "usb/Dwc3.c",
    mod / "usb/UsbHostClass.c",
    mod / "kernel/QcomXnuUsbDebug.c",
    mod / "kernel/QcomUsbScreenshot.c",
]
cwd = rec["directory"]
if not Path(cwd).is_dir():
    cwd = str(ro_base / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT")
objs = []
for src in sources:
    obj = out_dir / (src.stem + ".o")
    subprocess.run(build_cmd(src, obj), cwd=cwd, check=True)
    audit_macho(obj)
    objs.append(obj)

archive = out_dir / "libNx789jUsbCdc.a"
archive.unlink(missing_ok=True)
ar_bin = next((shutil.which(n) for n in ("llvm-ar", "llvm-ar-18", "ar") if shutil.which(n)), "ar")
nm_bin = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
subprocess.run([ar_bin, "rcs", str(archive), *(str(o) for o in objs)], check=True)
defined = subprocess.check_output([nm_bin, "-U", str(archive)], text=True)
for sym in (
    "_qcom_usb_debug_init", "_qcom_usb_debug_stop",
    "_qcom_usb_debug_suspend_for_host", "_qcom_usb_debug_resume_device", "_qcom_usb_debug_is_suspended",
    "_qcom_usb_debug_set_irq_quiesce_cb", "_qcom_usb_debug_irq_top_half",
    "_qcom_usb_debug_irq_arm", "_qcom_usb_debug_irq_disarm",
    "_qcom_usb_debug_recover_begin", "_qcom_usb_debug_recover_finish",
    "_qcom_usb_debug_get_recover_stats", "_qcom_usb_debug_boost_enum_window",
    "_qusb_hc_init", "_qusb_hc_set_role", "_qusb_hc_bind_config",
    "_qusb_uac2_set_sample_rate", "_qusb_hid_decode_gamepad", "_qusb_msc_probe",
):
    assert sym in defined, f"Missing {sym} in {archive}"
print(f"  Isolated libNx789jUsbCdc.a built OK ({archive.stat().st_size} B, {len(objs)} objs)")
PY
    printf '%s\n' "$USBCDC_FP" > "$USBCDC_STAMP"
  else
    echo "=== [1b/7] Reusing isolated $PERF_USBCDC_LIB (fingerprint matches) ==="
  fi
  USBCDC_LIB="$PERF_USBCDC_LIB"
fi

# Build isolated v16-all ath12k.o from $SYNC/scripts/kernel/build_ath12k_nx789j.sh (NEVER touches $RO_BASE)
PERF_ATH12K_DIR="$PERF_ROOT/build-ath12k"
PERF_ATH12K_OBJ="$PERF_ATH12K_DIR/out/ath12k.o"
if [ -f "$SYNC/scripts/kernel/build_ath12k_nx789j.sh" ]; then
  ATH12K_FP="$(sha256sum "$SYNC/scripts/kernel/build_ath12k_nx789j.sh" | awk '{print $1}')"
  ATH12K_STAMP="$PERF_ATH12K_DIR/.ath12k.sha256"
  if [ "$CLEAN" -eq 1 ] || [ ! -s "$PERF_ATH12K_OBJ" ] || [ "$(cat "$ATH12K_STAMP" 2>/dev/null || true)" != "$ATH12K_FP" ]; then
    ATH12K_ORIG_FOUND=""
    for cand in \
      "${ATH12K_ORIG:-}" \
      "$RO_BASE/repo/base/xnu-deps/build/ath12k" \
      "/root/hakios-nx789j-wifi-v16/base/xnu-deps/build/ath12k"; do
      if [ -n "$cand" ] && [ -d "$cand/obj" ]; then
        ATH12K_ORIG_FOUND="$cand"
        break
      fi
    done
    if [ -n "$ATH12K_ORIG_FOUND" ]; then
      echo "=== [1c/7] Building isolated ath12k.o in $PERF_ATH12K_DIR (orig=$ATH12K_ORIG_FOUND) ==="
      ATH12K_ORIG="$ATH12K_ORIG_FOUND" ATH12K_WORK="$PERF_ATH12K_DIR" bash "$SYNC/scripts/kernel/build_ath12k_nx789j.sh"
      printf '%s\n' "$ATH12K_FP" > "$ATH12K_STAMP"
    elif [ -s "/root/hakios-nx789j-wifi-v16/work/out/ath12k.o" ]; then
      echo "=== [1c/7] Copying verified RO v16 ath12k.o into $PERF_ATH12K_OBJ ==="
      mkdir -p "$PERF_ATH12K_DIR/out"
      cp -f "/root/hakios-nx789j-wifi-v16/work/out/ath12k.o" "$PERF_ATH12K_OBJ"
      printf '%s\n' "$ATH12K_FP" > "$ATH12K_STAMP"
    else
      echo "ERROR: Cannot find ATH12K_ORIG or prebuilt v16 ath12k.o" >&2
      exit 1
    fi
  else
    echo "=== [1c/7] Reusing isolated $PERF_ATH12K_OBJ (fingerprint matches) ==="
  fi
  ATH12K_OBJ="$PERF_ATH12K_OBJ"
fi

echo "=== [2/7] Staging patches/xnu-12377/added/ + incremental added-file hooks ==="
rm -rf "$STAGE"
mkdir -p "$STAGE/added"
cp -a "$SRC/added/." "$STAGE/added/"

python3 - "$SRC" "$STAGE/added" "$XNU" <<'PY'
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

with tempfile.TemporaryDirectory(prefix="perf1_added_hunks_") as td:
    td_p = Path(td)

    rinp_h = stage / "bsd/sys/redwood_input.h"
    if rinp_h.is_file() and "REDWOOD_BUTTON_RINGER" not in rinp_h.read_text(encoding="utf-8"):
        hp = td_p / "periph_input_h.patch"
        hp.write_text(extract_file_hunks(src / "periph-t111-hooks.patch", {"bsd/sys/redwood_input.h"}), encoding="utf-8")
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(hp)], check=True)
        print("  Applied periph-t111-hooks.patch (bsd/sys/redwood_input.h)")

    bl_cpp = stage / "iokit/Kernel/MiniAppleARMBacklight.cpp"
    if bl_cpp.is_file() and "MiniAppleARMBacklightSetAutoMillinits(" not in bl_cpp.read_text(encoding="utf-8"):
        hp = td_p / "sensors_bl.patch"
        hp.write_text(extract_file_hunks(src / "sensors-hook-t111.patch", {"iokit/Kernel/MiniAppleARMBacklight.cpp"}), encoding="utf-8")
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(hp)], check=True)
        print("  Applied sensors-hook-t111.patch (MiniAppleARMBacklight.cpp)")

    gpe = stage / "iokit/Kernel/GenericARMPE.cpp"
    if gpe.is_file() and "MiniIOHIDResourceStart" not in gpe.read_text(encoding="utf-8"):
        hp = td_p / "hid_added.patch"
        hp.write_text(
            extract_file_hunks(src / "hid-resource-t117.patch", {"iokit/Kernel/GenericARMPE.cpp", "iokit/Kernel/MiniDrivers.h"}),
            encoding="utf-8",
        )
        subprocess.run(["patch", "-p1", "--fuzz=0", "-s", "-d", str(stage), "-i", str(hp)], check=True)
        print("  Applied hid-resource-t117.patch (GenericARMPE.cpp, MiniDrivers.h)")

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

echo "=== [3/7] Building exporthdrs & full mach.development.bcm2837 (-j$JOBS) ==="
mkdir -p "$XNU/BUILD/obj/EXPORT_HDRS/libsa"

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
  grep -nE "\*\*\* \[|error:|fatal error:|No such file or directory|Undefined symbols|ld:|duplicate symbol|multiple definition|Stop\." "$LOG" | tail -n 80 >&2 || true
  echo "=== Last 80 lines of $LOG ===" >&2
  tail -n 80 "$LOG" >&2
  exit 1
fi

K_SIZE="$(stat -c%s "$K_BUILD")"
K_SHA="$(sha256sum "$K_BUILD" | awk '{print $1}')"
echo "  KERNEL_BUILT_OK elapsed=${ELAPSED}s size=$K_SIZE sha256=$K_SHA"

grep -q 'CONFIG_TASK_MAX="1024"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
grep -q 'CONFIG_THREAD_MAX="3072"' "$OBJ/osfmk/DEVELOPMENT/Makefile"
echo "  CONFIG_TASK_MAX=1024 / CONFIG_THREAD_MAX=3072 verified"

echo "=== [4/7] Verifying non-vacuous FP_ARITH=0 across ALL 48+2 modified/Phase-1/V3 TUs + udiv=0 in _apfs_fletcher64 + call-sites ==="
python3 - "$OBJ" "$PERF_ROOT/build-usbcdc" <<'PY'
import re
import shutil
import subprocess
import sys
from pathlib import Path

obj_root = Path(sys.argv[1])
usbcdc_dir = Path(sys.argv[2])
llvm_objdump = (
    shutil.which("llvm-objdump-18")
    or shutil.which("/usr/bin/llvm-objdump-18")
    or shutil.which("/opt/unixnu-linux/llvm/bin/llvm-objdump")
    or shutil.which("llvm-objdump")
)
assert llvm_objdump, "llvm-objdump not found"

mandatory = [
    obj_root / "osfmk/DEVELOPMENT/cpu.o",
    obj_root / "osfmk/DEVELOPMENT/clock.o",
    obj_root / "osfmk/DEVELOPMENT/pmap.o",
    obj_root / "osfmk/DEVELOPMENT/psci_smp.o",
    obj_root / "osfmk/DEVELOPMENT/hakios_cpu_idle.o",
    obj_root / "osfmk/DEVELOPMENT/sched_prim.o",
    obj_root / "osfmk/DEVELOPMENT/loader_return.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_cpu.o",
    obj_root / "bsd/DEVELOPMENT/redwood_rm_fan.o",
    obj_root / "bsd/DEVELOPMENT/redwood_input.o",
    obj_root / "bsd/DEVELOPMENT/redwood_buttons.o",
    obj_root / "iokit/DEVELOPMENT/MiniIOMobileFramebuffer.cpo",
    obj_root / "iokit/DEVELOPMENT/MiniIOSurface.cpo",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_dpu.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_wifi.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_wlan.o",
    obj_root / "bsd/DEVELOPMENT/redwood_apple80211.o",
    obj_root / "bsd/DEVELOPMENT/redwood_net.o",
    obj_root / "bsd/DEVELOPMENT/redwood_sta.o",
    obj_root / "bsd/DEVELOPMENT/hakios_nx789j_touch.o",
    obj_root / "bsd/DEVELOPMENT/apfs_lib.o",
    obj_root / "bsd/DEVELOPMENT/apfs_vfsops.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_gpu.o",
    obj_root / "iokit/DEVELOPMENT/RedwoodGPU.cpo",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_camera.o",
    obj_root / "bsd/DEVELOPMENT/nx789j_spectra_hw.o",
    obj_root / "bsd/DEVELOPMENT/nx789j_iris.o",
    obj_root / "bsd/DEVELOPMENT/nx789j_iris_hfi.o",
    obj_root / "bsd/DEVELOPMENT/redwood_sensors.o",
    obj_root / "bsd/DEVELOPMENT/redwood_torch.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_audio.o",
    obj_root / "bsd/DEVELOPMENT/redwood_audio.o",
    obj_root / "bsd/DEVELOPMENT/redwood_speaker.o",
    obj_root / "bsd/DEVELOPMENT/redwood_bt.o",
    obj_root / "bsd/DEVELOPMENT/hakios_dada_btsk.o",
    obj_root / "bsd/DEVELOPMENT/redwood_usb_data.o",
    obj_root / "bsd/DEVELOPMENT/redwood_usb_drd.o",
    obj_root / "bsd/DEVELOPMENT/redwood_xhci.o",
    obj_root / "bsd/DEVELOPMENT/redwood_nfc.o",
    obj_root / "bsd/DEVELOPMENT/redwood_adsp.o",
    obj_root / "bsd/DEVELOPMENT/redwood_battery.o",
    obj_root / "iokit/DEVELOPMENT/RedwoodBattery.cpo",
    obj_root / "bsd/DEVELOPMENT/redwood_gps.o",
    obj_root / "bsd/DEVELOPMENT/hakios_nx789j_modem.o",
    obj_root / "bsd/DEVELOPMENT/hakios_nx789j_tftp.o",
    obj_root / "bsd/DEVELOPMENT/hakios_bb_efs.o",
    obj_root / "bsd/DEVELOPMENT/hakios_bb_qmux.o",
    obj_root / "bsd/DEVELOPMENT/hakios_ipa_v55.o",
    obj_root / "iokit/DEVELOPMENT/HakiosBaseband.cpo",
    obj_root / "bsd/DEVELOPMENT/redwood_ufs.o",
    obj_root / "bsd/DEVELOPMENT/redwood_ufshc.o",
    obj_root / "osfmk/DEVELOPMENT/mc_provider.o",
    obj_root / "bsd/DEVELOPMENT/esp_core.o",
    obj_root / "bsd/DEVELOPMENT/nexus_traffic_rule_inet.o",
    obj_root / "bsd/DEVELOPMENT/nexus_traffic_rule_eth.o",
    obj_root / "bsd/DEVELOPMENT/redwood_fingerprint.o",
    obj_root / "bsd/DEVELOPMENT/hakios_fairplay.o",
    obj_root / "osfmk/DEVELOPMENT/vm_apple_protect.o",
    obj_root / "iokit/DEVELOPMENT/MiniAppleKeyStore.cpo",
    obj_root / "iokit/DEVELOPMENT/MiniAppleCredentialManager.cpo",
    obj_root / "iokit/DEVELOPMENT/MiniAppleEffaceableStorage.cpo",
    obj_root / "bsd/DEVELOPMENT/vfs_syscalls.o",
    obj_root / "bsd/DEVELOPMENT/bsd_init.o",
    obj_root / "bsd/DEVELOPMENT/kern_memorystatus.o",
]
if (usbcdc_dir / "Dwc3.o").is_file():
    mandatory.append(usbcdc_dir / "Dwc3.o")
if (usbcdc_dir / "QcomXnuUsbDebug.o").is_file():
    mandatory.append(usbcdc_dir / "QcomXnuUsbDebug.o")
if (usbcdc_dir / "UsbHostClass.o").is_file():
    mandatory.append(usbcdc_dir / "UsbHostClass.o")
ath12k_iso = usbcdc_dir.parent / "build-ath12k/out/ath12k.o"
if ath12k_iso.is_file():
    mandatory.append(ath12k_iso)

insn_re = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{8}|[0-9a-f]{2}\s+[0-9a-f]{2}\s+[0-9a-f]{2}\s+[0-9a-f]{2})\s+")
fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|fmadd|fmsub|fnmadd|fnmsub|fsqrt|fcmp|fcmpe|fcvt|fcvtz|scvtf|ucvtf|fabs|fmax|fmin|frint|fmla|fmls)\b")

for obj in mandatory:
    assert obj.is_file(), f"Missing mandatory built object: {obj}"
    dis = subprocess.run([llvm_objdump, "-d", "-r", str(obj)], capture_output=True, text=True, check=True).stdout
    insns = [ln for ln in dis.splitlines() if insn_re.match(ln)]
    assert len(insns) >= 50, f"Vacuous disassembly for {obj}: {len(insns)} insns"
    hits = [ln for ln in insns if fp_re.search(ln)]
    if hits:
        print(f"ERROR: FP_ARITH={len(hits)} in {obj.name}: {hits[:5]}", file=sys.stderr)
        sys.exit(1)
    if "___udivti3" in dis:
        print(f"ERROR: ___udivti3 reference found in {obj.name}", file=sys.stderr)
        sys.exit(1)
    extra = ""
    if obj.name == "pmap.o":
        assert "_hakios_splash_nc_lo" in dis and "_hakios_splash_nc_hi" in dis, \
            "pmap.o missing _hakios_splash_nc_lo/_hi (pmap-splash-normal-nc-g10.patch not applied!)"
        extra = ", splash_nc_lo/hi=OK"
    elif obj.name == "clock.o":
        assert "_nx789j_timebase_info_compat" in dis, \
            "clock.o missing _nx789j_timebase_info_compat call (timebase-compat-32bit-w59.patch not applied!)"
        extra = ", tb_compat_w59=OK"
    elif obj.name == "hakios_dada_dpu.o":
        assert "_hakios_splash_nc_lo" in dis and "_hakios_splash_nc_hi" in dis, \
            "hakios_dada_dpu.o missing weak refs to _hakios_splash_nc_lo/_hi"
        extra = ", splash_nc arm=OK"
    elif obj.name == "apfs_lib.o":
        fdis = subprocess.run(
            [llvm_objdump, "-d", "--disassemble-symbols=_apfs_fletcher64", str(obj)],
            capture_output=True, text=True, check=True,
        ).stdout
        finsns = [ln for ln in fdis.splitlines() if insn_re.match(ln)]
        assert len(finsns) >= 15, f"Missing _apfs_fletcher64 insns: {len(finsns)}"
        divs = [ln for ln in finsns if re.search(r"\t(?:udiv|sdiv)\b", ln)]
        assert not divs, f"Division found in _apfs_fletcher64: {divs}"
        extra = f", _apfs_fletcher64={len(finsns)} insns udiv=0"
    elif obj.name == "redwood_input.o":
        assert "_redwood_rm_fan_init" in dis, "redwood_input.o missing call to _redwood_rm_fan_init"
        assert "_redwood_bt_init" in dis, "redwood_input.o missing call to _redwood_bt_init"
        assert "_redwood_fingerprint_init" in dis, "redwood_input.o missing call to _redwood_fingerprint_init"
        assert "_hakios_ipa_boot_init" in dis, "redwood_input.o missing call to _hakios_ipa_boot_init"
        assert "_hakios_fairplay_init" in dis, "redwood_input.o missing call to _hakios_fairplay_init"
        extra = ", calls fan+bt+fp+ipa+fairplay init=OK"
    elif obj.name == "hakios_nx789j_modem.o":
        assert "_redwood_gps_init" in dis and "_redwood_gps_bind_transport" in dis, \
            "hakios_nx789j_modem.o missing inlined GNSS QMI_LOC hooks"
        assert "_hakios_bb_bridge_start" in dis, \
            "hakios_nx789j_modem.o missing BB bridge hook"
        extra = ", BB+GNSS QRTR coexistence=OK"
    elif obj.name == "loader_return.o":
        cnt = dis.count("_redwood_rm_fan_quiesce")
        assert cnt >= 3, f"loader_return.o expected >=3 _redwood_rm_fan_quiesce refs, got {cnt}"
        assert "_redwood_bt_quiesce" in dis and "_redwood_bt_stop" in dis, "loader_return.o missing BT stop/quiesce"
        assert "_redwood_usb_drd_quiesce" in dis and "_redwood_nfc_quiesce" in dis, "loader_return.o missing USB/NFC quiesce"
        assert "_redwood_fingerprint_quiesce" in dis, "loader_return.o missing FP quiesce"
        extra = f", fan({cnt})+bt+usb+nfc+fp quiesce=OK"
    elif obj.name == "sched_prim.o":
        assert "_hakios_pick_idle_cpu" in dis and "_hakios_should_override_idle_hint" in dis, \
            "sched_prim.o missing Wave-3 Oryon Prime hooks"
        extra = ", Wave-3 Oryon hooks=OK"
    elif obj.name == "nx789j_spectra_hw.o":
        assert "_hakios_camcc_spectra_get" in dis and "_hakios_camcc_spectra_put" in dis, \
            "nx789j_spectra_hw.o missing P0#1 shared CAMCC coordinator calls"
        extra = ", P0#1 CAMCC coordinator calls=OK"
    elif obj.name in ("nexus_traffic_rule_inet.o", "nexus_traffic_rule_eth.o"):
        sym = "_inet_traffic_rule_notify" if obj.name == "nexus_traffic_rule_inet.o" else "_eth_traffic_rule_notify"
        fdis = subprocess.run(
            [llvm_objdump, "-d", f"--disassemble-symbols={sym}", str(obj)],
            capture_output=True, text=True, check=True,
        ).stdout
        finsns = [ln for ln in fdis.splitlines() if insn_re.match(ln)]
        cbzs = [ln for ln in finsns if re.search(r"\tcbz\b", ln)]
        assert len(cbzs) >= 3, f"{obj.name} {sym} missing NA(ifp)/nifna_netif/nif_nx NULL guards (cbz={len(cbzs)})"
        extra = f", {sym} NULL-guards(cbz={len(cbzs)})=OK"
    elif obj.name == "bsd_init.o":
        assert "_qcom_usb_wake_worker" in dis, "bsd_init.o missing _qcom_usb_wake_worker"
        assert "_hakios_dada_panel_is_off" in dis, "bsd_init.o missing v22 dark-idle _hakios_dada_panel_is_off ref"
        extra = ", v22 USB dark-idle=OK"
    rel_name = obj.relative_to(obj_root) if str(obj).startswith(str(obj_root)) else obj.name
    print(f"  FP_ARITH=0 OK: {rel_name} ({obj.stat().st_size} B, insns={len(insns)}{extra})")
PY

echo "=== [5/7] Verifying linked Wave-1/2/3 + GPU-G1 + Camera + Phase-1 Full-Platform symbols in mach.development.bcm2837 ==="
NM_BIN="/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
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
    "sysopt_wave1": [
        "_psci_idle_mode",
        "_psci_idle_supported",
        "_sysctl__hw_nx789j_cpu_profile",
        "_sysctl__hw_nx789j_cpu_max_khz",
        "_sysctl__hw_nx789j_cpu_stats",
        "_sysctl__hw_nx789j_fan_auto",
        "_sysctl__hw_nx789j_fan_stats",
        "_redwood_rm_fan_init",
    ],
    "sysopt_wave2_apfs": [
        "_apfs_fletcher64",
        "_apfs_checksum_ok",
        "_sysctl__kern_apfs_stats",
    ],
    "sysopt_wave3": [
        "_hakios_prime_cpu_mask",
        "_hakios_prime_bias_get",
        "_hakios_prime_bias_set",
        "_hakios_prime_sched_stats",
        "_hakios_should_override_idle_hint",
        "_hakios_pick_idle_cpu",
        "_sysctl__hw_nx789j_prime_bias",
        "_sysctl__hw_nx789j_wifi_dark_scan_ms",
        "_redwood_rm_fan_quiesce",
        "_preheat_min_bytes",
    ],
    "sysopt_wave5": [
        "_hakios_psci_set_interactive",
        "_psci_smp_wfi_skips",
        "_redwood_tl",
    ],
    "v16_all_upgrades": [
        "_hakios_dada_wifi_skb_dma_alloc",
        "_hakios_dada_wifi_verbose",
        "_hakios_dada_wifi_wake_tx",
        "_sysctl__kern_redwood_battery_health",
        "_hakios_bb_qmux_nas_ind_targets",
    ],
    "v17_all_upgrades": [
        "_hakios_splash_nc_lo",
        "_hakios_splash_nc_hi",
        "_hakios_dada_scanout_zc_eligible",
        "_hakios_dada_scanout_wait_latch",
        "_hakios_dada_gpu_splash_zc_ready",
        "_rwnfc_release_cleanup",
    ],
    "gpu_g1": [
        "_hakios_dada_gpu_init",
        "_dada_gpu_submit",
        "_sysctl__hw_nx789j_gpu_min_mhz",
        "_sysctl__hw_nx789j_gpu_max_mhz",
        "_sysctl__hw_nx789j_gpu_lock_mhz",
        "_sysctl__hw_nx789j_gpu_stats",
        "_RedwoodGPUStart",
    ],
    "camera_t154_video_multicam": [
        "_hakios_camcc_top_get",
        "_hakios_camcc_top_put",
        "_hakios_camcc_spectra_get",
        "_hakios_camcc_spectra_put",
        "_hakios_camcc_quiesce_release_lockless",
        "_hakios_camcc_get_refcounts",
        "_sysctl__hw_nx789j_cam_stats",
    ],
    "p1_bt_audio": [
        "_redwood_bt_init",
        "_redwood_bt_stop",
        "_redwood_bt_quiesce",
        "_redwood_bt_get_audio_link",
        "_sysctl__hw_nx789j_bt_ctl",
        "_sysctl__hw_nx789j_bt_stats",
        "_sysctl__hw_nx789j_bt_audio_link",
        "_hakios_dada_audio_init",
        "_sysctl__hw_nx789j_audio_dsp",
        "_sysctl__hw_nx789j_audio_dsp_stats",
    ],
    "p1_usb_nfc": [
        "_redwood_usb_drd_init",
        "_redwood_usb_drd_quiesce",
        "_sysctl__hw_nx789j_usb_role",
        "_sysctl__hw_nx789j_usb_drd_stats",
        "_sysctl__hw_nx789j_usb_pd_stats",
        "_sysctl__hw_nx789j_usb_pd_caps",
        "_sysctl__hw_nx789j_usb_pd_mv",
        "_sysctl__hw_nx789j_usb_pd_ma",
        "_sysctl__hw_nx789j_usb_pd_mw",
        "_sysctl__hw_nx789j_usb_pd_pps_active",
        "_redwood_xhci_kernel_start",
        "_redwood_xhci_kernel_quiesce",
        "_redwood_nfc_init",
        "_redwood_nfc_quiesce",
        "_sysctl__hw_nx789j_nfc_ctl",
        "_sysctl__hw_nx789j_nfc_stats",
        "_qcom_usb_debug_suspend_for_host",
        "_qcom_usb_debug_resume_device",
        "_qcom_usb_debug_is_suspended",
        "_qusb_hc_init",
        "_qusb_hc_set_role",
        "_qusb_hc_bind_config",
    ],
    "p1_bio_gnss": [
        "_redwood_gps_init",
        "_redwood_gps_quiesce",
        "_sysctl__hw_nx789j_gps_probe",
        "_sysctl__hw_nx789j_gps_ctrl",
        "_redwood_fingerprint_init",
        "_redwood_fingerprint_quiesce",
        "_sysctl__hw_nx789j_fp_probe",
        "_sysctl__hw_nx789j_fp_hbm_en",
    ],
    "bb_m3_efs_tftp_qmux_ipa": [
        "_hakios_bb_efs_init",
        "_hakios_bb_efs_gate_check",
        "_hakios_bb_efs_scsi_gate_eval",
        "_redwood_ufs_read_lun",
        "_sysctl__kern_hakios_bb_efs",
        "_sysctl__kern_hakios_bb_efs_denied",
        "_hakios_tftp_init",
        "_hakios_tftp_rx",
        "_hakios_bb_qmux_init",
        "_hakios_bb_bridge_enabled",
        "_hakios_bb_bridge_start",
        "_hakios_bb_bridge_bind_transport",
        "_hakios_bb_bridge_qrtr_rx",
        "_hakios_ipa_boot_init",
        "_hakios_ipa_init",
        "_hakios_ipa_hw_start",
        "_hakios_ipa_data_send",
        "_sysctl__hw_nx789j_ipa_stats",
        "_redwood_speaker_set_route",
        "_hakios_dada_audio_set_voice_mode",
        "_sysctl__hw_nx789j_voice_mode",
    ],
    "v20_sysopt_upgrades": [
        "_hakios_splash_nc_lo",
        "_hakios_splash_nc_hi",
        "_hakios_dada_scanout_claim_slot",
        "_hakios_dada_scanout_present_slot",
        "_hakios_dada_scanout_wait_latch",
        "_hakios_dada_scanout_zc_slot_count",
        "__ZN19IOMobileFramebuffer11latchReaperEv",
        "__ZN19IOMobileFramebuffer15drainScanRetireEv",
        "__ZN19IOMobileFramebuffer8swapWaitEjj",
        "__ZN19IOMobileFramebuffer15markSwapLatchedEj",
        "__ZL29sysctl__hw_nx789j_fb_swapwait",
        "_inet_traffic_rule_notify",
        "_eth_traffic_rule_notify",
        "_hakios_cpu_idle_set_panel_dark",
        "_redwood_sensors_panel_wake",
    ],
    "v22_idle_volte_upgrades": [
        "_hakios_dada_audio_notify_volume",
        "_hakios_ipa_set_tx_wake_cb",
        "_hakios_bb_bridge_set_tx_wake_cb",
        "_qcom_usb_wake_worker",
    ],
    "v23_sysopt_pwr_upgrades": [
        "_hakios_dada_cpu_panel_wake",
        "_hakios_nx789j_touch_panel_wake",
        "_hakios_fb_panel_wake",
        "_qcom_usb_debug_set_irq_quiesce_cb",
        "_qcom_usb_debug_irq_top_half",
        "_qcom_usb_debug_irq_arm",
        "_qcom_usb_debug_irq_disarm",
    ],
    "gpu_g11_zpool": [
        "__ZL24redwood_gpu_zpool_workerPvi",
        "__ZL32sysctl__hw_redwood_gpu_zpool_hit",
        "__ZL33sysctl__hw_redwood_gpu_zpool_miss",
        "__ZL35sysctl__hw_redwood_gpu_zpool_zeroed",
        "__ZL34sysctl__hw_redwood_gpu_zpool_stats",
    ],
    "keystore_acm_v58": [
        "_MiniAppleCredentialManagerStart",
        "_MiniAppleCredentialManagerCopyPassphrase",
        "_MiniAppleCredentialManagerAttachVerifiedPassphrase",
        "_MiniAppleKeyStoreVerifyPasscodeKernel",
        "_MiniAppleKeyStoreQueryStateKernel",
        "_MiniAppleEffaceableStorageStart",
    ],
    "wave43_fairplay_pager": [
        "_hakios_fairplay_init",
        "_sysctl__hw_nx789j_fp_stats",
        "_text_crypter_create_hook_set",
        "_apple_protect_pager_setup",
    ],
    "wave59_timebase_compat": [
        "_nx789j_timebase_info_compat",
        "_sysctl__hw_nx789j_tb_compat",
        "_sysctl__hw_nx789j_tb3_procs",
        "_sysctl__hw_nx789j_tb_compat_stats",
    ],
    "wave68_usb_recover_wuwa": [
        "_qcom_usb_debug_recover_begin",
        "_qcom_usb_debug_recover_finish",
        "_qcom_usb_debug_get_recover_stats",
        "_qcom_usb_debug_boost_enum_window",
        "_qcom_usb_notify_cable_state",
        "_qcom_usb_request_recover",
        "_sysctl__hw_nx789j_usb_recover",
    ],
    "core_baseline": [
        "_redwood_ufs_init",
        "_ufshc_write",
        "_ufshc_set_write_window",
        "_redwood_adsp_stop",
        "_hakios_dada_camera_init",
        "_gARM_FEAT_TLBIRANGE",
        "_bootstrap_pagetables",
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

# Verify Wave-81 4K bootstrap page-table pool compiled at 40 pages (163840 bytes)
ASSYM_FILE="$OBJ/osfmk/DEVELOPMENT/assym.s"
test -f "$ASSYM_FILE"
grep -qE '^#define[[:space:]]+BOOTSTRAP_TABLE_BYTES[[:space:]]+163840$' "$ASSYM_FILE" || {
  echo "ERROR: Expected BOOTSTRAP_TABLE_BYTES=163840 in $ASSYM_FILE" >&2
  grep -E 'BOOTSTRAP_TABLE_BYTES' "$ASSYM_FILE" >&2 || true
  exit 1
}
echo "  BOOTSTRAP_TABLE_OK: BOOTSTRAP_TABLE_BYTES=163840 (40 x 4 KiB pages)"

TEST_FAIL=0
if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "=== [6/7] Running ALL ${#HOST_SUITES[@]} Host ASan+UBSan Suites ==="
  verify_host_test_sync_preflight
  HOST_TEST_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export SPECTRA_SPG3_BIN="$RO_BASE/tmp_test/stage2_trial154_root/fw/spectra_golden_p3.bin"
  export HAKIOS_XNU_BASE="$RO_BASE"
  export CAM_N1B_N2_WORK="$PERF_ROOT/tmp_cam_n1b_n2"
  SPECTRA_EXEC_WORK="$PERF_ROOT/tmp_cam_spectra_exec"
  export IRIS_STOCK_MBN="$RO_BASE/tmp_test/stage2_trial154_root/fw/vpu35_4v.mbn"
  export CAM3AD_TUNED_BIN="$RO_BASE/stock_re_full/com.zte.tuned.zte_ov50e40_aston.bin"
  mkdir -p "$CAM_N1B_N2_WORK" "$SPECTRA_EXEC_WORK"
  for suite_rel in "${HOST_SUITES[@]}"; do
    suite="$(basename "$suite_rel")"
    echo "--- Running $suite ---"
    suite_args=()
    if [ "$suite" = "test_spectra_t141_host.py" ] || \
       [ "$suite" = "test_cam_t126_host.py" ] || \
       [ "$suite" = "test_cam3ad_t151_host.py" ] || \
       [ "$suite" = "test_cam_native_n1b_n2_host.py" ] || \
       [ "$suite" = "test_af_t153_host.py" ] || \
       [ "$suite" = "test_cam_spectra_exec_host.py" ] || \
       [ "$suite" = "test_cam_m2_dynamic_cdm_host.py" ] || \
       [ "$suite" = "test_dualboot_hotd_pull_sync_ufs_host.py" ] || \
       [ "$suite" = "test_dualboot_wave30_pack_xpc_jb_ufs_host.py" ]; then
      suite_args=("$SYNC")
    fi
    if ! env -u HOST_CC -u CC OUT_DIR="$SPECTRA_EXEC_WORK" PATH="$HOST_TEST_PATH" python3 "$SYNC/$suite_rel" "${suite_args[@]}"; then
      echo "ERROR: Host suite FAILED: $suite" >&2
      TEST_FAIL=1
    else
      echo "  SUITE_PASS: $suite"
    fi
  done
fi

if [ "$TEST_FAIL" -ne 0 ]; then
  echo "ERROR: One or more host suites failed!" >&2
  exit 1
fi

echo "=== [7/7] Staging mach.development.bcm2837 + RO Sentinel Post-Check ==="
cp -f "$K_BUILD" "$OUT_DIR/mach.development.bcm2837.tmp"
mv -f "$OUT_DIR/mach.development.bcm2837.tmp" "$OUT_DIR/mach.development.bcm2837"
printf '%s  mach.development.bcm2837\n' "$K_SHA" > "$OUT_DIR/mach.development.bcm2837.sha256"

POST_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "  RO Sentinel (post): $POST_SENTINEL"
test "$PRE_SENTINEL" = "$POST_SENTINEL"

echo "PERF1_KERNEL_BUILD_OK size=$K_SIZE sha256=$K_SHA elapsed=${ELAPSED}s"
echo "PERF1_ALL_KERNEL_GATES_PASS"
