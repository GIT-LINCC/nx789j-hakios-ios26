#!/usr/bin/env python3
"""Reproducible GPU stack builder for GPU Opt G1 (NX789J / iOS 26 / Adreno 830).

Builds UniXNU/AdrenoMetal @ a4f768f6 + PR #79 (command buffer monitor non-deadlock)
+ PR #84 (compositor render-worker QoS scheduling) + NX789J delta
+ UniXNU/metal2vulkan @ 87a869f7 + 0001..0014 + 0096 (consumer worker start hook)
+ G1/M3 adaptive foreground 3D game slab tier in g1-RedwoodMetalPlugin.mm.

Strictly isolated to /root/hakios-nx789j-gpu/gpu2-opt and
/root/hakios-nx789j-gpu/out/RedwoodMetal_gpu1.
NEVER writes to /root/hakios-nx789j/gpu2-t125 or /root/hakios-nx789j/tmp_test/.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time

WORK_ROOT = "/root/hakios-nx789j-gpu/gpu2-opt"
AM_DIR = os.path.join(WORK_ROOT, "AdrenoMetal")
M2V_DIR = os.path.join(WORK_ROOT, "metal2vulkan")
BB_DIR = os.path.join(WORK_ROOT, "build-bridge")
BP_DIR = os.path.join(WORK_ROOT, "build-plugin")
TARGET_DIR = os.path.join(WORK_ROOT, "m2v-target")
HOST_TARGET_DIR = os.path.join(WORK_ROOT, "m2v-host-target")
OUT_BRIDGE = os.path.join(WORK_ROOT, "out-bridge")
OUT_PLUGIN = os.path.join(WORK_ROOT, "out-plugin")
OUT_DIR = "/root/hakios-nx789j-gpu/out"
OUT_BIN = os.path.join(OUT_DIR, "RedwoodMetal_gpu1")

# Read-only reference inputs on xiaoxin (NEVER modified)
RO_T117_ROOT = "/root/hakios-nx789j/gpu2-t117"
RO_PAUTH_JSON = os.path.join(RO_T117_ROOT, "arm64e-apple-ios-pauth.json")
RO_CARGO_LOCK = os.path.join(RO_T117_ROOT, "build-bridge/Cargo.lock")
RO_PM4_O = os.path.join(RO_T117_ROOT, "build-plugin/AdrenoPM4.o")
RO_GEN_DIR = os.path.join(RO_T117_ROOT, "build-plugin/gen")
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_MESA_INC = "/root/hakios-nx789j/gpu2-work/mesa/include"
RO_SDK = "/root/hakios-nx789j/sdk/iPhoneOS.sdk"
CLANG = "/opt/unixnu-linux/llvm/bin/clang"
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LLVM_AS = "/usr/bin/llvm-as-18"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"

PLUGIN_MM = os.path.join(WORK_ROOT, "g1-RedwoodMetalPlugin.mm")
SDK_COMPAT_H = os.path.join(WORK_ROOT, "metal_sdk_compat.h")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_timed(cmd, env=None, cwd=None, label=""):
    t0 = time.monotonic()
    wrapped = ["/usr/bin/time", "-v"] + cmd
    print(f"\n[RUN {label}] {' '.join(cmd)}", flush=True)
    proc = subprocess.run(wrapped, env=env, cwd=cwd, capture_output=True, text=True)
    dt = time.monotonic() - t0
    rss_kb = 0
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
    if m:
        rss_kb = int(m.group(1))
    rss_mib = rss_kb / 1024.0
    if proc.returncode != 0:
        print(f"[FAIL {label}] rc={proc.returncode} time={dt:.1f}s peak_rss={rss_mib:.1f} MiB", flush=True)
        print("STDOUT (tail):\n" + proc.stdout[-4000:], flush=True)
        print("STDERR (tail):\n" + proc.stderr[-4000:], flush=True)
        sys.exit(proc.returncode)
    print(f"[PASS {label}] time={dt:.1f}s peak_rss={rss_mib:.1f} MiB", flush=True)
    return rss_mib, dt, proc.stdout


def assemble_air_fixtures():
    os.makedirs(BB_DIR, exist_ok=True)
    fixtures = [
        (
            os.path.join(M2V_DIR, "crates/metal2vulkan-validation/fixtures/public/examples/runtime_examples.ll"),
            os.path.join(BB_DIR, "runtime_examples.air"),
            True,
        ),
        (
            os.path.join(M2V_DIR, "crates/metal2vulkan-validation/fixtures/public/kernel_function_constant_gate_fold.ll"),
            os.path.join(BB_DIR, "function_constant.air"),
            True,
        ),
        (
            os.path.join(AM_DIR, "shaders/scanout_convert.ll"),
            os.path.join(BB_DIR, "scanout_convert.air"),
            False,
        ),
        (
            os.path.join(AM_DIR, "shaders/ycbcr_convert.ll"),
            os.path.join(BB_DIR, "ycbcr_convert.air"),
            False,
        ),
        (
            os.path.join(AM_DIR, "shaders/rotate_surface.ll"),
            os.path.join(BB_DIR, "rotate_surface.air"),
            False,
        ),
    ]
    llvm_as = LLVM_AS if os.path.exists(LLVM_AS) else (shutil.which("llvm-as") or "llvm-as")
    for src, dst, rewrite_captures in fixtures:
        if rewrite_captures:
            txt = open(src, "r", encoding="utf-8").read().replace("captures(none)", "nocapture")
            tmp = dst + ".tmp.ll"
            with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                f.write(txt)
            try:
                subprocess.run([llvm_as, "-o", dst, tmp], check=True)
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
        else:
            subprocess.run([llvm_as, "-o", dst, src], check=True)
        print(f"  AIR OK: {os.path.basename(dst)} ({os.path.getsize(dst)} B)")


def compute_runtime_id():
    rev = subprocess.check_output(["git", "-C", M2V_DIR, "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", M2V_DIR, "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def write_bridge_manifest():
    os.makedirs(BB_DIR, exist_ok=True)
    lock_dst = os.path.join(BB_DIR, "Cargo.lock")
    if not os.path.exists(lock_dst) and os.path.exists(RO_CARGO_LOCK):
        shutil.copy2(RO_CARGO_LOCK, lock_dst)
    toml = f"""[package]
name = "native-metal-bridge"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"

[workspace]

[lib]
crate-type = ["staticlib", "rlib"]
path = "{AM_DIR}/bridge/NativeMetalBridge.rs"

[dependencies]
metal2vulkan = {{ path = "{M2V_DIR}/crates/metal2vulkan", features = ["ash"] }}
metal2vulkan-runtime = {{ path = "{M2V_DIR}/crates/metal2vulkan-runtime" }}
libc = "0.2"
sha2 = {{ version = "0.11", default-features = false }}

[profile.release]
opt-level = 3
debug = 0
strip = "debuginfo"
lto = false
codegen-units = 16
panic = "unwind"
incremental = false
"""
    with open(os.path.join(BB_DIR, "Cargo.toml"), "w", encoding="utf-8", newline="\n") as f:
        f.write(toml)
    print(f"  Wrote {BB_DIR}/Cargo.toml")


def bridge_env(rid, for_ios=True, jobs=2):
    env = os.environ.copy()
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/cc"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["RAYON_NUM_THREADS"] = "2"
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = "adrenometal-a4f768f6-pr79-pr84-nx789j-g1"
    env["NMB_FIXTURE_AIR"] = os.path.join(BB_DIR, "runtime_examples.air")
    env["NMB_FC_AIR"] = os.path.join(BB_DIR, "function_constant.air")
    env["NMB_SCANOUT_AIR"] = os.path.join(BB_DIR, "scanout_convert.air")
    env["NMB_YCBCR_AIR"] = os.path.join(BB_DIR, "ycbcr_convert.air")
    env["NMB_ROTATE_AIR"] = os.path.join(BB_DIR, "rotate_surface.air")
    if for_ios:
        env["IPHONEOS_DEPLOYMENT_TARGET"] = "26.0"
        env["PAUTHTEST_SYSROOT"] = RO_SDK
        env["CC_arm64e_apple_ios_pauth"] = RO_IOS_CLANG
        env["CFLAGS_arm64e_apple_ios_pauth"] = f"-target arm64e-apple-ios26.0 -isysroot {RO_SDK}"
        env["AR_arm64e_apple_ios_pauth"] = shutil.which("llvm-ar") or "/opt/unixnu-linux/CommandLineTools/usr/bin/ar"
        env["RUSTFLAGS"] = (
            "-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics "
            "-C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
        )
    else:
        env["RUSTFLAGS"] = "-C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
    return env


def build_objc_objects():
    gen_dir = os.path.join(BP_DIR, "gen")
    os.makedirs(gen_dir, exist_ok=True)
    shutil.copy2(os.path.join(RO_GEN_DIR, "NativeTurnipShaders.h"), os.path.join(gen_dir, "NativeTurnipShaders.h"))
    shutil.copy2(SDK_COMPAT_H if os.path.exists(SDK_COMPAT_H) else os.path.join(RO_GEN_DIR, "metal_sdk_compat.h"), os.path.join(gen_dir, "metal_sdk_compat.h"))
    plugin_copy = os.path.join(BP_DIR, "RedwoodMetalPlugin.mm")
    shutil.copy2(PLUGIN_MM, plugin_copy)
    pm4_o = os.path.join(BP_DIR, "AdrenoPM4.o")
    shutil.copy2(RO_PM4_O, pm4_o)

    base_flags = [
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", RO_SDK,
        "-O2", "-fstack-protector-strong",
    ]
    fe_o = os.path.join(BP_DIR, "NativeBridgeMetalFrontend.o")
    pl_o = os.path.join(BP_DIR, "RedwoodMetalPlugin.o")
    objc_flags = base_flags + [
        "-std=c++17", "-fobjc-arc", "-Wno-deprecated-declarations",
        "-include", os.path.join(gen_dir, "metal_sdk_compat.h"),
        "-I", AM_DIR,
        "-I", RO_MESA_INC,
        "-I", gen_dir,
        "-x", "objective-c++",
    ]
    run_timed(
        [CLANGXX] + objc_flags + ["-c", os.path.join(AM_DIR, "NativeBridgeMetalFrontend.mm"), "-o", fe_o],
        label="objc-Frontend",
    )
    run_timed(
        [CLANGXX] + objc_flags + ["-c", plugin_copy, "-o", pl_o],
        label="objc-Plugin",
    )
    return pm4_o, fe_o, pl_o


def build_rust_ios(rid, jobs=2):
    os.makedirs(OUT_BRIDGE, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=jobs)
    manifest = os.path.join(BB_DIR, "Cargo.toml")
    common = [
        CARGO, "+nightly", "build", "--release", f"-j{jobs}", "--offline",
        "--manifest-path", manifest,
        "--target", RO_PAUTH_JSON,
        "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
        "--target-dir", TARGET_DIR,
    ]
    stats = []
    for pkg in ["metal2vulkan-air", "metal2vulkan", "metal2vulkan-runtime"]:
        rss, dt, _ = run_timed(common + ["-p", pkg], env=env, label=f"cargo-ios-{pkg}")
        stats.append((f"ios:{pkg}", rss, dt))
    rss, dt, _ = run_timed(common + ["--lib"], env=env, label="cargo-ios-native-metal-bridge")
    stats.append(("ios:native-metal-bridge", rss, dt))

    src_a = os.path.join(TARGET_DIR, "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a")
    dst_a = os.path.join(OUT_BRIDGE, "libnative_metal_bridge.a")
    shutil.copy2(src_a, dst_a)
    print(f"  Built staticlib: {dst_a} ({os.path.getsize(dst_a):,} B)")
    return dst_a, stats


def link_and_sign(pm4_o, fe_o, pl_o, bridge_a):
    os.makedirs(OUT_DIR, exist_ok=True)
    bundle_dir = os.path.join(OUT_PLUGIN, "RedwoodMetal.bundle")
    os.makedirs(bundle_dir, exist_ok=True)
    bundle_bin = os.path.join(bundle_dir, "RedwoodMetal")
    link_cmd = [
        CLANGXX,
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", RO_SDK,
        f"--ld-path={LD64}",
        "-bundle",
        pl_o, fe_o, pm4_o, bridge_a,
        "-Wl,-dead_strip",
        "-lobjc", "-lz",
        "-framework", "Foundation",
        "-framework", "Metal",
        "-framework", "IOSurface",
        "-framework", "CoreFoundation",
        "-o", bundle_bin,
    ]
    run_timed(link_cmd, label="link-RedwoodMetal")
    run_timed([STRIP, "-x", bundle_bin], label="strip-RedwoodMetal")
    run_timed([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", bundle_bin], label="codesign-RedwoodMetal")
    run_timed([CODESIGN, "-v", bundle_bin], label="codesign-verify")
    shutil.copy2(bundle_bin, OUT_BIN)
    run_timed([CODESIGN, "-v", OUT_BIN], label="codesign-verify-final")
    return OUT_BIN


def run_host_unit_tests(rid, jobs=4):
    env = bridge_env(rid, for_ios=False, jobs=jobs)
    manifest = os.path.join(BB_DIR, "Cargo.toml")
    m2v_manifest = os.path.join(M2V_DIR, "Cargo.toml")
    stats = []
    for flt in [
        "nx789j_cache_cap_tests",
        "nx789j_floor_memory_fallback_tests",
        "obs3::tests",
        "lazy_staging",
        "trim_reserves",
    ]:
        rss, dt, out = run_timed(
            [CARGO, "+nightly", "test", f"-j{jobs}", "--offline", "--manifest-path", m2v_manifest,
             "-p", "metal2vulkan-runtime", "--lib", "--target-dir", HOST_TARGET_DIR, flt, "--", "--nocapture"],
            env=env, label=f"host-test-{flt}",
        )
        print(out.strip())
        stats.append((f"test:{flt}", rss, dt))
    for flt in ["rotation::tests", "capabilities::tests", "texture::tests"]:
        rss, dt, out = run_timed(
            [CARGO, "+nightly", "test", f"-j{jobs}", "--offline", "--manifest-path", manifest, "--lib",
             "--target-dir", HOST_TARGET_DIR, flt, "--", "--nocapture"],
            env=env, label=f"host-test-{flt.split('::')[0]}",
        )
        print(out.strip())
        stats.append((f"test:{flt.split('::')[0]}", rss, dt))
    # PR #84 host C++ test if present
    sched_test = os.path.join(AM_DIR, "bridge/render_worker_scheduling_host.cpp")
    if os.path.exists(sched_test):
        exe = os.path.join(BP_DIR, "render_worker_scheduling_host")
        os.makedirs(BP_DIR, exist_ok=True)
        run_timed(
            ["clang++-18", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-I", AM_DIR, sched_test, "-o", exe],
            label="host-compile-pr84-sched",
        )
        rss, dt, out = run_timed([exe], label="host-run-pr84-sched")
        print(out.strip())
        stats.append(("test:pr84-sched", rss, dt))
    return stats


def verify_binary(path):
    print(f"\n=== VERIFYING {path} ===")
    size = os.path.getsize(path)
    digest = sha256_file(path)
    print(f"  size={size:,} B  sha256={digest}")
    file_out = subprocess.check_output(["file", path], text=True).strip()
    print(f"  file: {file_out}")
    assert "arm64e" in file_out, f"Not arm64e: {file_out}"
    otool_h = subprocess.check_output([OTOOL, "-hv", path], text=True)
    assert "ARM64" in otool_h and ("USR00" in otool_h or "PAC00" in otool_h) and "BUNDLE" in otool_h, "Unexpected header"
    otool_l = subprocess.check_output([OTOOL, "-L", path], text=True)
    for line in otool_l.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Unexpected dylib dep: {dep}"
    subprocess.run([CODESIGN, "-v", path], check=True)
    nm_out = subprocess.check_output([NM, "-gU", path], text=True)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out, "Missing NSPrincipalClass NativeAdrenoMetalDevice"
    raw = open(path, "rb").read()
    for marker in [
        b"AdrenoMetal a4f768f6+PR79+PR84 G1",
        b"game-tier active",
        b"REDWOOD_GAME_MODE",
        b"TU_DARWIN_HOST_IMPORT",
        b"TU_DARWIN_HOST_SELECTIVE",
        b"tu_darwin_note_surface",
        b"tu_darwin_touch_host",
        b"METAL2VULKAN_PASS_FUSION",
        b"METAL2VULKAN_FB_INPASS",
        b"METAL2VULKAN_LAZY_STAGING",
        b"METAL2VULKAN_TRIM_RESERVES",
        b"METAL2VULKAN_INLINE_ENCODE",
        b"M2V_SHADER_CACHE_MB",
        b"/private/var/redwood-hot/metallib-cache",
        b"rotate_surface",
        b"NB_MIN_COMMIT_MS",
    ]:
        assert marker in raw, f"Missing expected marker in binary: {marker!r}"
        print(f"  marker OK: {marker.decode('ascii')}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objc-only", action="store_true")
    ap.add_argument("--tests-only", action="store_true")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()

    assemble_air_fixtures()
    rid = compute_runtime_id()
    print(f"  NMB_RUNTIME_ID={rid}")
    write_bridge_manifest()

    if args.objc_only:
        build_objc_objects()
        print("OBJC_CHECK_OK")
        return

    if args.tests_only:
        run_host_unit_tests(rid, jobs=max(args.jobs, 4))
        print("HOST_TESTS_OK")
        return

    pm4_o, fe_o, pl_o = build_objc_objects()
    bridge_a, ios_stats = build_rust_ios(rid, jobs=args.jobs)
    out = link_and_sign(pm4_o, fe_o, pl_o, bridge_a)
    verify_binary(out)
    test_stats = [] if args.skip_tests else run_host_unit_tests(rid, jobs=max(args.jobs, 4))
    print("\n=== PEAK RSS SUMMARY ===")
    for name, rss, dt in ios_stats + test_stats:
        print(f"  {name:30s}: peak_rss={rss:7.1f} MiB  time={dt:6.1f}s")
    print("BUILD_GPU_G1_OK")


if __name__ == "__main__":
    main()
