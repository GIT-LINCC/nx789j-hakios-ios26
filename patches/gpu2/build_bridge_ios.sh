#!/bin/bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:/opt/unixnu-linux/llvm/bin:$PATH"
export NMB_RUNTIME_ID="ee8dfdfd1bdb43c3920147695692f68d"
export NMB_COMPONENT_ID="adrenometal-cc0a4e8e57d2-dada"
export NMB_FIXTURE_AIR="/root/hakios-nx789j/gpu2-work/build-bridge/runtime_examples.air"
export NMB_FC_AIR="/root/hakios-nx789j/gpu2-work/build-bridge/function_constant.air"
export NMB_SCANOUT_AIR="/root/hakios-nx789j/gpu2-work/build-bridge/scanout_convert.air"
export IPHONEOS_DEPLOYMENT_TARGET=26.0
export PAUTHTEST_SYSROOT="/root/hakios-nx789j/sdk/iPhoneOS.sdk"
export CC_arm64e_apple_ios_pauth="/root/hakios-nx789j/gpu2-work/bin/ios-clang"
export CFLAGS_arm64e_apple_ios_pauth="-target arm64e-apple-ios26.0 -isysroot /root/hakios-nx789j/sdk/iPhoneOS.sdk"
export AR_arm64e_apple_ios_pauth="/opt/unixnu-linux/llvm/bin/llvm-ar"
export RUSTFLAGS="-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics"

cargo +nightly build --release -j4 \
    --manifest-path "/root/hakios-nx789j/gpu2-work/build-bridge/Cargo.toml" \
    --target "/root/hakios-nx789j/repo/gpu2/rust/arm64e-apple-ios-pauth.json" \
    -Zjson-target-spec -Zbuild-std=std,panic_unwind \
    --target-dir "/root/hakios-nx789j/gpu2-work/m2v-target"

cp "/root/hakios-nx789j/gpu2-work/m2v-target/arm64e-apple-ios-pauth/release/libnative_metal_bridge.a" "/root/hakios-nx789j/gpu2-work/out-bridge/libnative_metal_bridge.a"
ls -la "/root/hakios-nx789j/gpu2-work/out-bridge/libnative_metal_bridge.a"
echo "BRIDGE_BUILD_OK rid=ee8dfdfd1bdb43c3920147695692f68d"
