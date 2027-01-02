#!/usr/bin/env python3
"""Reproducible remote cross-builder for NX789J libNativeMetalA830.dylib (arm64e PAC00).

Builds NX789J NativeMetal A830 (AIR -> NIR -> IR3 -> PM4) from the public fork
https://github.com/GIT-LINCC/NativeMetal (branch `nx789j-a830-mainline`, based on
UniXNU/NativeMetal `100be55` + PR #93/#108) against pinned Mesa 85fda3b36405
compiler static archives on remote build host `xiaoxin` (Ubuntu-24.04 WSL2) and
verifies:
  1. Host Rust unit tests (`cargo test -p backend-xnu-adreno --offline`)
  2. Arm64e PAC00 Rust FFI (`libnative_metal_v2_ffi.a`) + C++20 (`pm4-a740` with
     `-DNM_PM4_ENABLE_A8XX=1`, `compiler-shim`, `air-to-nir` with `-DNM_AIR_HAS_MESA=1`)
     + Objective-C++ (`NativeAdrenoMetalV2.mm`)
  3. Zero Vulkan / Turnip / metal2vulkan / libLLVM / PrivateFrameworks linkage
  4. Exported `_nm_v2_create_device_for_port` symbol and valid ad-hoc code signature
  5. Stages `/root/hakios-nx789j-gpu/out/libNativeMetalA830.dylib` with SHA-256
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

NATIVEMETAL_REPO_URL = "https://github.com/GIT-LINCC/NativeMetal.git"
NATIVEMETAL_BRANCH = "nx789j-a830-mainline"
DEFAULT_NM_SRC = Path(os.environ.get("NX_NATIVEMETAL_SRC", r"H:\unixnu-work\NativeMetal"))
DEFAULT_REMOTE_NM = "/root/hakios-nx789j-nm/NativeMetal"
DEFAULT_REMOTE_OUT = "/root/hakios-nx789j-gpu/out/libNativeMetalA830.dylib"
DEFAULT_REMOTE_MESA_SRC = "/root/hakios-nx789j-nm/mesa-nm"
DEFAULT_REMOTE_MESA_BLD = "/root/hakios-nx789j-nm/build-mesa-nm"

SYNC_INCLUDE_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust",
    "cpp",
    "objc",
    "schema",
)

FORBIDDEN_LINK_TOKENS = (
    "vulkan",
    "freedreno",
    "metal2vulkan",
    "LLVM",
    "PrivateFrameworks",
)

NM_IOS26_SDK_COMPAT_H = r"""#pragma once
#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#ifndef MTLLanguageVersion3_1
#define MTLLanguageVersion3_1 ((MTLLanguageVersion)((3 << 16) + 1))
#endif
#ifndef MTL_MATH_MODE_COMPAT
#define MTL_MATH_MODE_COMPAT 1
enum {
    MTLMathModeSafe = 0,
    MTLMathModeRelaxed = 1,
    MTLMathModeFast = 2,
};
enum {
    MTLMathFloatingPointFunctionsFast = 0,
    MTLMathFloatingPointFunctionsPrecise = 1,
};
#endif
#ifndef MTLTextureUsageShaderAtomic
#define MTLTextureUsageShaderAtomic ((MTLTextureUsage)0x0020)
#endif

typedef MTLArgumentAccess MTLBindingAccess;
static const MTLBindingAccess MTLBindingAccessReadOnly  = MTLArgumentAccessReadOnly;
static const MTLBindingAccess MTLBindingAccessReadWrite = MTLArgumentAccessReadWrite;
static const MTLBindingAccess MTLBindingAccessWriteOnly = MTLArgumentAccessWriteOnly;

#ifndef MTL_DATA_TYPE_BFLOAT_COMPAT
#define MTL_DATA_TYPE_BFLOAT_COMPAT 1
static const MTLDataType MTLDataTypeBFloat  = (MTLDataType)121;
static const MTLDataType MTLDataTypeBFloat2 = (MTLDataType)122;
static const MTLDataType MTLDataTypeBFloat3 = (MTLDataType)123;
static const MTLDataType MTLDataTypeBFloat4 = (MTLDataType)124;
#endif

#ifndef MTL_ATTRIBUTE_STRIDE_STATIC_COMPAT
#define MTL_ATTRIBUTE_STRIDE_STATIC_COMPAT 1
static const NSUInteger MTLAttributeStrideStatic = NSUIntegerMax;
#endif

typedef NS_ENUM(NSInteger, MTLShaderValidation) {
    MTLShaderValidationDefault  = 0,
    MTLShaderValidationEnabled  = 1,
    MTLShaderValidationDisabled = 2,
};

typedef NS_ENUM(NSInteger, MTLBufferSparseTier) {
    MTLBufferSparseTierNone = 0,
    MTLBufferSparseTier1    = 1,
};

typedef NS_ENUM(NSInteger, MTLTextureSparseTier) {
    MTLTextureSparseTierNone = 0,
    MTLTextureSparseTier1    = 1,
    MTLTextureSparseTier2    = 2,
};

NS_ASSUME_NONNULL_BEGIN
@protocol MTLAllocation <NSObject>
@property (readonly) NSUInteger allocatedSize;
@end

@interface MTLResidencySetDescriptor : NSObject <NSCopying>
@property (nullable, copy, nonatomic) NSString *label;
@property (nonatomic) NSUInteger initialCapacity;
@end

@protocol MTLResidencySet <NSObject>
@property (readonly) id<MTLDevice> device;
@property (nullable, readonly) NSString *label;
@property (readonly) uint64_t allocatedSize;
@property (readonly) NSArray<id<MTLAllocation>> *allAllocations;
@property (readonly) NSUInteger allocationCount;
- (void)requestResidency;
- (void)endResidency;
- (void)addAllocation:(id<MTLAllocation>)allocation;
- (void)addAllocations:(const id<MTLAllocation> _Nonnull [_Nonnull])allocations count:(NSUInteger)count;
- (void)removeAllocation:(id<MTLAllocation>)allocation;
- (void)removeAllocations:(const id<MTLAllocation> _Nonnull [_Nonnull])allocations count:(NSUInteger)count;
- (void)removeAllAllocations;
- (BOOL)containsAllocation:(id<MTLAllocation>)anAllocation;
- (void)commit;
@end

@interface NSObject (NMV2ResidencySetCompat)
- (void)useResidencySet:(id<MTLResidencySet>)residencySet;
- (void)useResidencySets:(const id<MTLResidencySet> _Nonnull [_Nonnull])residencySets count:(NSUInteger)count;
@end
NS_ASSUME_NONNULL_END

// iOS 16.4 Metal.tbd lacks OBJC_CLASS_$_MTLFunctionReflection (introduced in iOS 26);
// subclass NSObject so NMV2FunctionReflection links cleanly with all reflection selectors.
#define MTLFunctionReflection NSObject
#endif
"""


def run_xiaoxin_bash(script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=script.replace("\r\n", "\n").encode("utf-8"),
        capture_output=True,
    )
    stdout = res.stdout.decode("utf-8", "replace")
    stderr = res.stderr.decode("utf-8", "replace")
    if stdout:
        sys.stdout.write(stdout)
    if stderr:
        sys.stderr.write(stderr)
    if check and res.returncode != 0:
        raise RuntimeError(f"xiaoxin remote bash exited with {res.returncode}")
    return subprocess.CompletedProcess(res.args, res.returncode, stdout, stderr)


def sync_sources_to_xiaoxin(local_src: Path, remote_nm: str) -> None:
    if not (local_src / "Cargo.toml").is_file():
        raise FileNotFoundError(f"Missing NativeMetal Cargo.toml under {local_src}")
    buf = io.BytesIO()
    count = 0
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in SYNC_INCLUDE_PATHS:
            p = local_src / rel
            if not p.exists():
                continue
            if p.is_file():
                tf.add(p, arcname=rel)
                count += 1
            else:
                for sub in sorted(p.rglob("*")):
                    parts = set(sub.relative_to(local_src).parts)
                    if parts & {"target", "target-ios", "build", ".git", "__pycache__"}:
                        continue
                    if sub.is_file():
                        tf.add(sub, arcname=sub.relative_to(local_src).as_posix())
                        count += 1
    payload = buf.getvalue()
    print(f"=== [sync] Streaming {count} files ({len(payload) / 1024:.1f} KiB) -> xiaoxin:{remote_nm} ===")
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- mkdir -p {remote_nm}"],
        check=True,
    )
    res = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- tar -xzf - -C {remote_nm}"],
        input=payload,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Source sync failed ({res.returncode}): {res.stderr.decode('utf-8', 'replace')}")


def build_remote(remote_nm: str, remote_out: str, *, mesa_src: str, mesa_bld: str, skip_tests: bool, fast: bool) -> dict:
    slot_cmd = "xiaoxin-slot light --timeout 300" if fast else "xiaoxin-slot heavy --timeout 600"
    test_block = "" if skip_tests else f"""
echo '=== [1/4] Host Rust (backend-xnu-adreno + metal-plan) & C++ (pm4_a740_test A8XX) unit tests ==='
RUSTFLAGS='' cargo test --offline --manifest-path '{remote_nm}/Cargo.toml' -p backend-xnu-adreno
RUSTFLAGS='' cargo test --offline --manifest-path '{remote_nm}/Cargo.toml' -p metal-plan --lib
mkdir -p /tmp/nm_pm4_host_test
g++ -O2 -std=c++20 -DNM_PM4_ENABLE_A8XX=1 \\
  -I'{remote_nm}/schema/include' \\
  -I'{remote_nm}/cpp/pm4-a740/include' \\
  -I'{remote_nm}/cpp/pm4-a740/third_party/mesa-registers/generated' \\
  '{remote_nm}/cpp/pm4-a740/src/ib_writer.cpp' \\
  '{remote_nm}/cpp/pm4-a740/src/emitter.cpp' \\
  '{remote_nm}/cpp/pm4-a740/src/sysmem_3d.cpp' \\
  '{remote_nm}/cpp/pm4-a740/src/gmem_a740.cpp' \\
  '{remote_nm}/cpp/pm4-a740/src/ubwc_a740.cpp' \\
  '{remote_nm}/cpp/pm4-a740/src/descriptors_a740.cpp' \\
  '{remote_nm}/cpp/pm4-a740/tests/pm4_a740_test.cpp' \\
  -o /tmp/nm_pm4_host_test/pm4_a740_test
/tmp/nm_pm4_host_test/pm4_a740_test /tmp/nm_pm4_host_test/out.rd | tail -n 8
"""
    script = f"""set -euo pipefail
export PATH="/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

NM_DIR='{remote_nm}'
OUT_DIR=/root/hakios-nx789j-nm/build-ios-a830
OBJ_DIR="$OUT_DIR/obj"
mkdir -p "$OBJ_DIR" "$(dirname '{remote_out}')"

SDK=/root/hakios-nx789j/sdk/iPhoneOS.sdk
CLANGXX=/opt/unixnu-linux/llvm/bin/clang++
LD64=/opt/unixnu-linux/CommandLineTools/usr/bin/ld
STRIP=/opt/unixnu-linux/CommandLineTools/usr/bin/strip
CODESIGN=/root/hakios-nx789j/host-bin/codesign
OTOOL=/opt/unixnu-linux/CommandLineTools/usr/bin/otool
NM_BIN=/opt/unixnu-linux/CommandLineTools/usr/bin/nm
PAUTH_JSON=/root/hakios-nx789j/gpu2-t117/arm64e-apple-ios-pauth.json
IOS_CLANG=/root/hakios-nx789j/gpu2-work/bin/ios-clang
MESA_SRC='{mesa_src}'
MESA_BLD='{mesa_bld}'
RUST_FFI_A=/root/hakios-nx789j-nm/target-ios/arm64e-apple-ios-pauth/release/libnative_metal_v2_ffi.a

cat <<'EOHCOMPAT' > "$OUT_DIR/nm_ios26_sdk_compat.h"
{NM_IOS26_SDK_COMPAT_H.rstrip()}
EOHCOMPAT

{slot_cmd} -- bash -lc "
  set -euo pipefail
  export PATH='/root/.cargo/bin:/usr/local/bin:/usr/bin:/bin'
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/cc
  export CARGO_BUILD_JOBS=4
  export IPHONEOS_DEPLOYMENT_TARGET=26.0
  export PAUTHTEST_SYSROOT='$SDK'
  export CC_arm64e_apple_ios_pauth='$IOS_CLANG'
  export CFLAGS_arm64e_apple_ios_pauth='-target arm64e-apple-ios26.0 -isysroot $SDK'
  export AR_arm64e_apple_ios_pauth='/opt/unixnu-linux/CommandLineTools/usr/bin/ar'
  export RUSTFLAGS='-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics -C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2'
{test_block}
  echo '=== [2/4] Building Rust libnative_metal_v2_ffi.a (arm64e PAC00) ==='
  cargo +nightly build --release -j4 --offline \\
    --manifest-path '$NM_DIR/Cargo.toml' \\
    -p native-metal-v2-ffi --lib \\
    --target '$PAUTH_JSON' \\
    -Zjson-target-spec -Zbuild-std=std,panic_unwind \\
    --target-dir /root/hakios-nx789j-nm/target-ios

  echo '=== [3/4] Compiling C++20 pm4-a740 (A8XX) + compiler-shim + air-to-nir + NativeAdrenoMetalV2.mm ==='
  BASE_CXX=(
    '$CLANGXX' -target arm64e-apple-ios26.0 -isysroot '$SDK'
    -O2 -std=c++20 -fstack-protector-strong -DNDEBUG -D_DARWIN_C_SOURCE
  )
  PM4_FLAGS=(
    \"\${{BASE_CXX[@]}}\" -DNM_PM4_ENABLE_A8XX=1
    -I'$NM_DIR/schema/include'
    -I'$NM_DIR/cpp/pm4-a740/include'
    -I'$NM_DIR/cpp/pm4-a740/third_party/mesa-registers/generated'
  )
  AIR_FLAGS=(
    \"\${{BASE_CXX[@]}}\" -DNM_AIR_HAS_MESA=1 -DHAVE_FUNC_ATTRIBUTE_PACKED=1
    -DUTIL_ARCH_LITTLE_ENDIAN=1 -DUTIL_ARCH_BIG_ENDIAN=0
    -DHAVE_PTHREAD=1 -DHAVE_TIMESPEC_GET=1 -DHAVE_STRUCT_TIMESPEC=1
    -I'$NM_DIR/cpp/air-to-nir/include'
    -I'$NM_DIR/cpp/air-to-nir/src'
    -isystem '$MESA_SRC/include'
    -isystem '$MESA_SRC/src'
    -isystem '$MESA_SRC/src/compiler'
    -isystem '$MESA_SRC/src/compiler/nir'
    -isystem '$MESA_SRC/src/freedreno'
    -isystem '$MESA_SRC/src/freedreno/common'
    -isystem '$MESA_SRC/src/freedreno/ir3'
    -isystem '$MESA_BLD/src'
    -isystem '$MESA_BLD/src/compiler'
    -isystem '$MESA_BLD/src/compiler/nir'
    -isystem '$MESA_BLD/src/freedreno/ir3'
    -isystem '$MESA_BLD/src/freedreno/isa'
  )

  pids=()
  for f in ib_writer.cpp emitter.cpp sysmem_3d.cpp gmem_a740.cpp ubwc_a740.cpp descriptors_a740.cpp; do
    \"\${{PM4_FLAGS[@]}}\" -c '$NM_DIR/cpp/pm4-a740/src/'\"\$f\" -o '$OBJ_DIR/pm4_'\"\${{f%.cpp}}.o\" &
    pids+=(\$!)
  done
  \"\${{BASE_CXX[@]}}\" -I'$NM_DIR/schema/include' -I'$NM_DIR/cpp/compiler-shim/include' \\
    -c '$NM_DIR/cpp/compiler-shim/src/compiler_shim.cpp' -o '$OBJ_DIR/compiler_shim.o' &
  pids+=(\$!)
  for f in mtlb_parser.cpp bitcode_reader.cpp air_metadata.cpp air_to_nir.cpp ir3_pipeline.cpp air_to_nir_cabi.cpp air_cache.cpp; do
    \"\${{AIR_FLAGS[@]}}\" -c '$NM_DIR/cpp/air-to-nir/src/'\"\$f\" -o '$OBJ_DIR/air_'\"\${{f%.cpp}}.o\" &
    pids+=(\$!)
  done
  '$CLANGXX' -target arm64e-apple-ios26.0 -isysroot '$SDK' \\
    -O2 -std=c++20 -fobjc-arc -fstack-protector-strong -DNDEBUG \\
    -D_DARWIN_C_SOURCE -DNM_V2_DYLIB_ENTRY=1 -DNM_PM4_ENABLE_A8XX=1 -DNM_AIR_HAS_MESA=1 \\
    -Wno-deprecated-declarations -Wno-missing-field-initializers \\
    -include '$OUT_DIR/nm_ios26_sdk_compat.h' \\
    -I'$NM_DIR/objc/NativeAdrenoMetalV2' \\
    -I'$NM_DIR/schema/include' \\
    -I'$NM_DIR/cpp/pm4-a740/include' \\
    -I'$NM_DIR/cpp/air-to-nir/include' \\
    -x objective-c++ \\
    -c '$NM_DIR/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm' \\
    -o '$OBJ_DIR/NativeAdrenoMetalV2.o' &
  pids+=(\$!)
  for pid in \"\${{pids[@]}}\"; do
    wait \"\$pid\"
  done

  echo '=== [4/4] Linking, stripping, ad-hoc signing & verifying libNativeMetalA830.dylib ==='
  DYLIB='$OUT_DIR/libNativeMetalA830.dylib'
  '$CLANGXX' -target arm64e-apple-ios26.0 -isysroot '$SDK' \\
    --ld-path='$LD64' \\
    -dynamiclib -install_name '@rpath/libNativeMetalA830.dylib' \\
    '$OBJ_DIR/NativeAdrenoMetalV2.o' \\
    '$OBJ_DIR/pm4_ib_writer.o' \\
    '$OBJ_DIR/pm4_emitter.o' \\
    '$OBJ_DIR/pm4_sysmem_3d.o' \\
    '$OBJ_DIR/pm4_gmem_a740.o' \\
    '$OBJ_DIR/pm4_ubwc_a740.o' \\
    '$OBJ_DIR/pm4_descriptors_a740.o' \\
    '$OBJ_DIR/compiler_shim.o' \\
    '$OBJ_DIR/air_mtlb_parser.o' \\
    '$OBJ_DIR/air_bitcode_reader.o' \\
    '$OBJ_DIR/air_air_metadata.o' \\
    '$OBJ_DIR/air_air_to_nir.o' \\
    '$OBJ_DIR/air_ir3_pipeline.o' \\
    '$OBJ_DIR/air_air_to_nir_cabi.o' \\
    '$OBJ_DIR/air_air_cache.o' \\
    '$RUST_FFI_A' \\
    '$MESA_BLD/src/freedreno/ir3/libfreedreno_ir3.a' \\
    '$MESA_BLD/src/freedreno/isa/libir3encode.a' \\
    '$MESA_BLD/src/freedreno/isa/libir3decode.a' \\
    '$MESA_BLD/src/freedreno/common/libfreedreno_common.a' \\
    '$MESA_BLD/src/compiler/nir/libnir.a' \\
    '$MESA_BLD/src/compiler/isaspec/libisaspec.a' \\
    '$MESA_BLD/src/compiler/libcompiler.a' \\
    '$MESA_BLD/src/util/libmesa_util.a' \\
    '$MESA_BLD/src/c11/impl/libmesa_util_c11.a' \\
    '$MESA_BLD/src/util/libmesa_util_simd.a' \\
    '$MESA_BLD/src/util/blake3/libblake3.a' \\
    -Wl,-dead_strip \\
    -lobjc -lz \\
    -framework Foundation \\
    -framework Metal \\
    -framework IOSurface \\
    -framework CoreFoundation \\
    -framework QuartzCore \\
    -o \"\$DYLIB\"

  '$STRIP' -x \"\$DYLIB\"
  '$CODESIGN' -s - -f --identifier com.nx789j.NativeMetalA830 \"\$DYLIB\"
  '$CODESIGN' -v \"\$DYLIB\"
  cp \"\$DYLIB\" '{remote_out}'
"
OTOOL_OUT=$("$OTOOL" -L '{remote_out}')
printf '%s\n' "$OTOOL_OUT"
for bad in {' '.join(FORBIDDEN_LINK_TOKENS)}; do
  if printf '%s\n' "$OTOOL_OUT" | grep -qi "$bad"; then
    printf 'ERROR: forbidden linkage token %s found\n' "$bad" >&2
    exit 1
  fi
done
if ! "$NM_BIN" -gU '{remote_out}' | grep -q _nm_v2_create_device_for_port; then
  echo ERROR_missing_exported_symbol_nm_v2_create_device_for_port >&2
  exit 1
fi
SHA=$(sha256sum '{remote_out}' | cut -d' ' -f1)
BYTES=$(stat -c %s '{remote_out}')
printf 'NM_BUILD_JSON={{"path":"%s","bytes":%s,"sha256":"%s"}}\n' '{remote_out}' "$BYTES" "$SHA"
"""
    res = run_xiaoxin_bash(script)
    for line in res.stdout.splitlines():
        if line.startswith("NM_BUILD_JSON="):
            return json.loads(line.split("=", 1)[1])
    raise RuntimeError("Missing NM_BUILD_JSON summary in build output")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build NX789J arm64e PAC00 libNativeMetalA830.dylib on xiaoxin")
    ap.add_argument(
        "--nm-src",
        type=Path,
        default=DEFAULT_NM_SRC,
        help=(
            f"Local NativeMetal checkout path (clone {NATIVEMETAL_REPO_URL} "
            f"-b {NATIVEMETAL_BRANCH}; or set NX_NATIVEMETAL_SRC)"
        ),
    )
    ap.add_argument("--remote-nm", default=DEFAULT_REMOTE_NM, help="Remote NativeMetal staging path on xiaoxin")
    ap.add_argument("--remote-out", default=DEFAULT_REMOTE_OUT, help="Remote output dylib path on xiaoxin")
    ap.add_argument("--mesa-src", default=DEFAULT_REMOTE_MESA_SRC, help="Remote Mesa source dir on xiaoxin")
    ap.add_argument("--mesa-bld", default=DEFAULT_REMOTE_MESA_BLD, help="Remote Mesa build dir on xiaoxin")
    ap.add_argument("--sync", action="store_true", help="Sync local NativeMetal sources to xiaoxin before building")
    ap.add_argument("--skip-tests", action="store_true", help="Skip host Rust unit tests")
    ap.add_argument("--fast", action="store_true", help="Use xiaoxin-slot light for incremental rebuilds")
    args = ap.parse_args(argv)

    if args.sync:
        sync_sources_to_xiaoxin(args.nm_src, args.remote_nm)
    meta = build_remote(
        args.remote_nm,
        args.remote_out,
        mesa_src=args.mesa_src,
        mesa_bld=args.mesa_bld,
        skip_tests=args.skip_tests,
        fast=args.fast,
    )
    print("\n=== libNativeMetalA830.dylib BUILD & HYGIENE PASS ===")
    print(f"  --nativemetal-dylib-remote-path {meta['path']}")
    print(f"  --nativemetal-dylib-sha         {meta['sha256']}")
    print(f"  bytes                           {meta['bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
