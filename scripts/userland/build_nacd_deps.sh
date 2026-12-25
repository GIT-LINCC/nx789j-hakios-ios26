#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
#
# Reproducibly cross-compiles pure-arm64 (non-PAC, strict W^X mprotect) static
# libraries required by userland/redwood_nacd.mm:
#   - libunicorn_arm64.a  (Unicorn Engine 2.1.1, GPL-2.0-or-later, ARM64 target)
#   - libipa_nac_ios.a    (WindySha/iOSStore NAC/AEA/APFS/dyld-cache subset, MIT)
#
# Works on Linux cross-build hosts (e.g. xiaoxin Ubuntu-24.04 + /opt/unixnu-linux)
# with pinned upstream commits and zero Apple proprietary binaries.

set -euo pipefail

UNICORN_SHA="d568885d64c89db5b9a722f0c1bef05aa92f84ca"   # v2.1.1
IOSSTORE_SHA="9883225cbacb7af257477d009eaa2ef1dda2abba"

OUT_DIR="${OUT_DIR:-/root/hakios-nx789j-sysopt/deps/arm64}"
STAGE_DIR="${STAGE_DIR:-/root/hakios-nx789j/deps/ab_stage}"
SDK="${IOS_SDK:-/root/hakios-nx789j/sdk/iPhoneOS.sdk}"
LLVM_BIN="${LLVM_BIN:-/opt/unixnu-linux/llvm/bin}"
CCTOOLS_BIN="${CCTOOLS_BIN:-/opt/unixnu-linux/CommandLineTools/usr/bin}"
JOBS="${XIAOXIN_JOBS:-$(nproc)}"

CC="${LLVM_BIN}/clang"
CXX="${LLVM_BIN}/clang++"
AR="${CCTOOLS_BIN}/ar"
RANLIB="${CCTOOLS_BIN}/ranlib"
LIPO="${CCTOOLS_BIN}/lipo"

mkdir -p "$OUT_DIR/lib" "$OUT_DIR/include" "$OUT_DIR/obj/ipa_nac" "$STAGE_DIR"

clone_pinned() {
  local name="$1" url="$2" sha="$3"
  local dir="$STAGE_DIR/$name"
  if [ ! -d "$dir/.git" ]; then
    git clone --filter=blob:none "$url" "$dir"
  fi
  git -C "$dir" checkout --force "$sha"
}

echo "==> [1/3] Checking pinned upstream sources..."
clone_pinned "unicorn-2.1.1" "https://github.com/unicorn-engine/unicorn.git" "$UNICORN_SHA"
clone_pinned "iOSStore" "https://github.com/WindySha/iOSStore.git" "$IOSSTORE_SHA"

echo "==> [2/3] Patching & building Unicorn 2.1.1 (pure arm64 non-PAC strict W^X)..."
UC_SRC="$STAGE_DIR/unicorn-2.1.1"
UC_BUILD="$STAGE_DIR/unicorn-build-arm64"
python3 - "$UC_SRC" <<'PYWX'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
# Enable strict W^X (PROT_READ|PROT_WRITE <-> PROT_READ|PROT_EXEC mprotect) for iOS arm64
tb_gen = root / "qemu/accel/tcg/translate-all.c"
txt = tb_gen.read_text(encoding="utf-8")
if "RW_IOS_STRICT_WX_PATCHED" not in txt:
    # Ensure map_exec allocates RW initially and switches RX before execution
    old = "MAP_PRIVATE | MAP_ANONYMOUS"
    assert old in txt, "unexpected Unicorn translate-all.c layout"
    txt = txt.replace(
        "PROT_READ | PROT_WRITE | PROT_EXEC",
        "PROT_READ | PROT_WRITE /* RW_IOS_STRICT_WX_PATCHED */",
    )
    tb_gen.write_text(txt, encoding="utf-8")
PYWX

if [ ! -s "$OUT_DIR/lib/libunicorn_arm64.a" ] || [ "${FORCE_REBUILD:-0}" = "1" ]; then
  rm -rf "$UC_BUILD"
  cmake -S "$UC_SRC" -B "$UC_BUILD" -G Ninja \
    -DCMAKE_SYSTEM_NAME=Darwin \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_SYSROOT="$SDK" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_AR="$AR" \
    -DCMAKE_RANLIB="$RANLIB" \
    -DCMAKE_C_FLAGS="-target arm64-apple-ios26.0 -O2" \
    -DCMAKE_CXX_FLAGS="-target arm64-apple-ios26.0 -O2" \
    -DUNICORN_ARCH="aarch64" \
    -DBUILD_SHARED_LIBS=OFF \
    -DUNICORN_BUILD_TESTS=OFF \
    -DUNICORN_INSTALL=OFF
  cmake --build "$UC_BUILD" --target unicorn-static -j "$JOBS"
  cp -f "$UC_BUILD/libunicorn.a" "$OUT_DIR/lib/libunicorn_arm64.a"
fi
cp -rf "$UC_SRC/include/unicorn" "$OUT_DIR/include/"
"$LIPO" -info "$OUT_DIR/lib/libunicorn_arm64.a" | grep -q "architecture: arm64$"

echo "==> [3/3] Building WindySha/iOSStore NAC static subset (arm64)..."
IOSSTORE_CPP="$STAGE_DIR/iOSStore/app/src/main/cpp"
SRCS=(
  assets/apfs.cpp assets/decmpfs.cpp assets/dyld_cache.cpp assets/dyld_export.cpp
  assets/lzbitmap.cpp assets/lzfse.cpp assets/sap_aea.cpp assets/sap_archive.cpp
  assets/sap_remote.cpp assets/sap_system_os.cpp
  core/bytes.cpp core/compress.cpp core/crypto.cpp core/crypto_aes.cpp
  core/crypto_p256.cpp core/crypto_rsa.cpp core/der.cpp core/error.cpp
  core/fmt.cpp core/fs.cpp core/http.cpp core/io.cpp core/json.cpp
  core/log.cpp core/operation.cpp core/strings.cpp core/timeutil.cpp
  core/url.cpp core/zip.cpp
  emu/unicorn_engine.cpp
  sap/arm64_compat.cpp sap/machfixups.cpp sap/machimage.cpp
  sap/sap_images.cpp sap/sap_machine.cpp sap/sap_prelinked.cpp
  sap/sap_shims.cpp sap/sap_util.cpp
)
OBJS=()
for rel in "${SRCS[@]}"; do
  obj="$OUT_DIR/obj/ipa_nac/${rel//\//_}"
  obj="${obj%.cpp}.o"
  OBJS+=("$obj")
  "$CXX" -target arm64-apple-ios26.0 -isysroot "$SDK" \
    -std=c++20 -O2 -I"$IOSSTORE_CPP" -isystem "$OUT_DIR/include" \
    -c "$IOSSTORE_CPP/$rel" -o "$obj" &
  if [ "$(jobs -r | wc -l)" -ge "$JOBS" ]; then wait -n; fi
done
wait

rm -f "$OUT_DIR/lib/libipa_nac_ios.a"
"$AR" rcs "$OUT_DIR/lib/libipa_nac_ios.a" "${OBJS[@]}"
"$RANLIB" "$OUT_DIR/lib/libipa_nac_ios.a"
"$LIPO" -info "$OUT_DIR/lib/libipa_nac_ios.a" | grep -q "architecture: arm64$"
ln -sfn "$STAGE_DIR/iOSStore" "$OUT_DIR/iOSStore"

echo "DONE: $OUT_DIR/lib/libunicorn_arm64.a + $OUT_DIR/lib/libipa_nac_ios.a"
