#!/usr/bin/env python3
"""Reproducible Stage-G1 GPU stack builder for trial-117 (NX789J / iOS 26 / Adreno 830).

Builds UniXNU/AdrenoMetal @ 0b7094bf + UniXNU/metal2vulkan @ 87a869f7 with NX789J
patches (P1-P5 + Runtime v2 RedwoodMetalPlugin.mm) under WSL 2.8 GiB memory limits
(Strategy M1: CARGO_BUILD_JOBS=1, RAYON_NUM_THREADS=1, debug=0, lto=false,
codegen-units=16, llvm-args=-threads=1, sequential crate build with RSS monitoring).

Strictly isolated to /root/hakios-nx789j/gpu2-t117 and /root/hakios-nx789j/tmp_test/RedwoodMetal_t117.
Never touches /root/hakios-nx789j/gpu2-work or /root/hakios-nx789j/tmp_test/RedwoodMetal_t108.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time

WORK_ROOT = "/root/hakios-nx789j/gpu2-t117"
AM_DIR = os.path.join(WORK_ROOT, "adrenometal")
M2V_DIR = os.path.join(WORK_ROOT, "metal2vulkan")
BB_DIR = os.path.join(WORK_ROOT, "build-bridge")
BP_DIR = os.path.join(WORK_ROOT, "build-plugin")
TARGET_DIR = os.path.join(WORK_ROOT, "m2v-target")
HOST_TARGET_DIR = os.path.join(WORK_ROOT, "m2v-host-target")
OUT_BRIDGE = os.path.join(WORK_ROOT, "out-bridge")
OUT_PLUGIN = os.path.join(WORK_ROOT, "out-plugin")
OUT_BIN = "/root/hakios-nx789j/tmp_test/RedwoodMetal_t117"

# Read-only reference inputs (NEVER modified)
RO_T108 = "/root/hakios-nx789j/tmp_test/RedwoodMetal_t108"
RO_PAUTH_JSON = "/root/hakios-nx789j/repo/gpu2/rust/arm64e-apple-ios-pauth.json"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_GEN_DIR = "/root/hakios-nx789j/gpu2-work/build-plugin/gen"
RO_ADRENOPM4 = "/root/hakios-nx789j/gpu2-work/adrenopm4"
RO_MESA_INC = "/root/hakios-nx789j/gpu2-work/mesa/include"
RO_SDK = "/root/hakios-nx789j/sdk/iPhoneOS.sdk"
CLANG = "/opt/unixnu-linux/llvm/bin/clang"
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"

REPO_ROOT = "/mnt/h/nx789j-hakios-ios26"
PATCH_M2V = os.path.join(REPO_ROOT, "patches/gpu2/t117-metal2vulkan.patch")
PATCH_AM = os.path.join(REPO_ROOT, "patches/gpu2/t117-adrenometal.patch")
PLUGIN_MM = os.path.join(REPO_ROOT, "patches/gpu2/t117-RedwoodMetalPlugin.mm")
SDK_COMPAT_H = os.path.join(REPO_ROOT, "patches/gpu2/metal_sdk_compat.h")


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
    for src, dst, rewrite_captures in fixtures:
        if rewrite_captures:
            txt = open(src, "r", encoding="utf-8").read().replace("captures(none)", "nocapture")
            tmp = dst + ".tmp.ll"
            with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                f.write(txt)
            try:
                subprocess.run(["llvm-as", "-o", dst, tmp], check=True)
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
        else:
            subprocess.run(["llvm-as", "-o", dst, src], check=True)
        print(f"  AIR OK: {os.path.basename(dst)} ({os.path.getsize(dst)} B)")


def compute_runtime_id():
    rev = subprocess.check_output(["git", "-C", M2V_DIR, "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", M2V_DIR, "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def write_bridge_manifest(m2_mode=False):
    os.makedirs(BB_DIR, exist_ok=True)
    opt_m2v = 'opt-level = 2\ncodegen-units = 32\n' if m2_mode else ""
    extra_pkg = ""
    if m2_mode:
        extra_pkg = (
            "\n[profile.release.package.metal2vulkan]\n"
            + opt_m2v
            + "\n[profile.release.package.metal2vulkan-runtime]\n"
            + opt_m2v
        )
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
codegen-units = {32 if m2_mode else 16}
panic = "unwind"
incremental = false
{extra_pkg}"""
    with open(os.path.join(BB_DIR, "Cargo.toml"), "w", encoding="utf-8", newline="\n") as f:
        f.write(toml)
    print(f"  Wrote {BB_DIR}/Cargo.toml (mode={'M2' if m2_mode else 'M1'})")


def bridge_env(rid, for_ios=True, m2_mode=False):
    env = os.environ.copy()
    # Keep system /usr/bin ahead of Darwin CommandLineTools so host build-scripts
    # (e.g. compiler_builtins) invoke Linux /usr/bin/cc rather than Darwin cc.
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/cc"
    env["CARGO_BUILD_JOBS"] = "1"
    env["RAYON_NUM_THREADS"] = "1"
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = "adrenometal-0b7094bf-nx789j-t117"
    env["NMB_FIXTURE_AIR"] = os.path.join(BB_DIR, "runtime_examples.air")
    env["NMB_FC_AIR"] = os.path.join(BB_DIR, "function_constant.air")
    env["NMB_SCANOUT_AIR"] = os.path.join(BB_DIR, "scanout_convert.air")
    env["NMB_YCBCR_AIR"] = os.path.join(BB_DIR, "ycbcr_convert.air")
    env["NMB_ROTATE_AIR"] = os.path.join(BB_DIR, "rotate_surface.air")
    cgu = "32" if m2_mode else "16"
    if for_ios:
        env["IPHONEOS_DEPLOYMENT_TARGET"] = "26.0"
        env["PAUTHTEST_SYSROOT"] = RO_SDK
        env["CC_arm64e_apple_ios_pauth"] = RO_IOS_CLANG
        env["CFLAGS_arm64e_apple_ios_pauth"] = f"-target arm64e-apple-ios26.0 -isysroot {RO_SDK}"
        env["AR_arm64e_apple_ios_pauth"] = shutil.which("llvm-ar") or "/opt/unixnu-linux/CommandLineTools/usr/bin/ar"
        env["RUSTFLAGS"] = (
            f"-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics "
            f"-C codegen-units={cgu} -C debuginfo=0 -C llvm-args=-threads=1"
        )
    else:
        env["RUSTFLAGS"] = f"-C codegen-units={cgu} -C debuginfo=0 -C llvm-args=-threads=1"
    return env


def apply_patches():
    for repo, patch in [(M2V_DIR, PATCH_M2V), (AM_DIR, PATCH_AM)]:
        subprocess.run(["git", "-C", repo, "reset", "--hard", "HEAD"], check=True)
        subprocess.run(["git", "-C", repo, "clean", "-fd"], check=True)
        subprocess.run(["git", "-C", repo, "apply", "--check", patch], check=True)
        subprocess.run(["git", "-C", repo, "apply", patch], check=True)
        print(f"  Applied {os.path.basename(patch)} to {repo}")


def build_objc_objects():
    gen_dir = os.path.join(BP_DIR, "gen")
    os.makedirs(gen_dir, exist_ok=True)
    shutil.copy2(os.path.join(RO_GEN_DIR, "NativeTurnipShaders.h"), os.path.join(gen_dir, "NativeTurnipShaders.h"))
    shutil.copy2(SDK_COMPAT_H, os.path.join(gen_dir, "metal_sdk_compat.h"))
    plugin_copy = os.path.join(BP_DIR, "RedwoodMetalPlugin.mm")
    shutil.copy2(PLUGIN_MM, plugin_copy)

    base_flags = [
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", RO_SDK,
        "-O2", "-fstack-protector-strong",
    ]
    pm4_o = os.path.join(BP_DIR, "AdrenoPM4.o")
    fe_o = os.path.join(BP_DIR, "NativeBridgeMetalFrontend.o")
    pl_o = os.path.join(BP_DIR, "RedwoodMetalPlugin.o")

    run_timed(
        [CLANG] + base_flags + ["-std=c11", "-c", os.path.join(RO_ADRENOPM4, "AdrenoPM4.c"), "-o", pm4_o],
        label="cc-AdrenoPM4",
    )
    objc_flags = base_flags + [
        "-std=c++17", "-fobjc-arc", "-Wno-deprecated-declarations",
        "-include", os.path.join(gen_dir, "metal_sdk_compat.h"),
        "-I", AM_DIR,
        "-I", RO_ADRENOPM4,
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


def build_rust_ios(rid, m2_mode=False):
    os.makedirs(OUT_BRIDGE, exist_ok=True)
    env = bridge_env(rid, for_ios=True, m2_mode=m2_mode)
    manifest = os.path.join(BB_DIR, "Cargo.toml")
    common = [
        CARGO, "+nightly", "build", "--release", "-j1", "--offline",
        "--manifest-path", manifest,
        "--target", RO_PAUTH_JSON,
        "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
        "--target-dir", TARGET_DIR,
    ]
    stats = []
    # Stage crates sequentially so each rustc exits and returns RSS before the next starts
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


def run_host_unit_tests(rid):
    env = bridge_env(rid, for_ios=False, m2_mode=False)
    manifest = os.path.join(BB_DIR, "Cargo.toml")
    stats = []
    # 1. m2v-runtime P5a/P5c/P5f unit tests
    for flt in ["nx789j_cache_cap_tests", "nx789j_block_len_tests", "nx789j_floor_memory_fallback_tests"]:
        rss, dt, out = run_timed(
            [CARGO, "test", "-j1", "--offline", "--manifest-path", os.path.join(M2V_DIR, "Cargo.toml"),
             "-p", "metal2vulkan-runtime", "--lib", "--target-dir", HOST_TARGET_DIR, flt, "--", "--nocapture"],
            env=env, label=f"host-test-{flt}",
        )
        print(out.strip())
        stats.append((f"test:{flt}", rss, dt))
    # 2. AdrenoMetal P4 rotation + AIR->SPIR-V translation tests & P6 capability alignment/memoryless tests
    for flt in ["rotation::tests", "capabilities::tests"]:
        rss, dt, out = run_timed(
            [CARGO, "test", "-j1", "--offline", "--manifest-path", manifest, "--lib",
             "--target-dir", HOST_TARGET_DIR, flt, "--", "--nocapture"],
            env=env, label=f"host-test-{flt.split('::')[0]}",
        )
        print(out.strip())
        stats.append((f"test:{flt.split('::')[0]}", rss, dt))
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
    print("  otool -hv:\n" + otool_h.strip())
    assert "ARM64" in otool_h and ("USR00" in otool_h or "PAC00" in otool_h) and "BUNDLE" in otool_h, "Unexpected header"
    otool_l = subprocess.check_output([OTOOL, "-L", path], text=True)
    print("  otool -L:\n" + otool_l.strip())
    for line in otool_l.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Unexpected dylib dep: {dep}"
    subprocess.run([CODESIGN, "-v", path], check=True)
    nm_out = subprocess.check_output([NM, "-gU", path], text=True)
    print(f"  global defined symbols: {len(nm_out.splitlines())}")
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out, "Missing NSPrincipalClass NativeAdrenoMetalDevice"
    raw = open(path, "rb").read()
    for marker in [
        b"AdrenoMetal 0b7094bf + m2v 87a869f7",
        b"TU_DARWIN_HOST_IMPORT",
        b"tu_darwin_note_surface",
        b"M2V_SHADER_CACHE_MB",
        b"M2V_BLOCK_MB",
        b"/private/var/redwood-hot/metallib-cache",
        b"rotate_surface",
        b"NB_MIN_COMMIT_MS",
    ]:
        assert marker in raw, f"Missing expected marker in binary: {marker!r}"
        print(f"  marker OK: {marker.decode('ascii')}")
    if os.path.exists(RO_T108):
        t108_sha = sha256_file(RO_T108)
        print(f"  RO RedwoodMetal_t108 intact: sha256={t108_sha}")
        assert t108_sha == "0e7cdb1645424f34b1acaac7fd1c8d3fbe7b04fd2397a380a1e2b8a93ef84b1c"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply-patches", action="store_true", help="Reset work repos to base and apply t117 patches")
    ap.add_argument("--objc-only", action="store_true", help="Only assemble AIR and compile ObjC++ objects (lightweight)")
    ap.add_argument("--tests-only", action="store_true", help="Only run targeted host Rust unit tests")
    ap.add_argument("--skip-tests", action="store_true", help="Skip host unit tests during full build")
    ap.add_argument("--m2", action="store_true", help="Use Strategy M2 (opt-level=2, codegen-units=32) for lower peak RSS")
    args = ap.parse_args()

    if args.apply_patches:
        apply_patches()
    assemble_air_fixtures()
    rid = compute_runtime_id()
    print(f"  NMB_RUNTIME_ID={rid}")
    write_bridge_manifest(m2_mode=args.m2)

    if args.objc_only:
        build_objc_objects()
        print("OBJC_CHECK_OK")
        return

    if args.tests_only:
        run_host_unit_tests(rid)
        return

    pm4_o, fe_o, pl_o = build_objc_objects()
    bridge_a, ios_stats = build_rust_ios(rid, m2_mode=args.m2)
    out = link_and_sign(pm4_o, fe_o, pl_o, bridge_a)
    verify_binary(out)
    test_stats = [] if args.skip_tests else run_host_unit_tests(rid)
    print("\n=== PEAK RSS SUMMARY ===")
    for name, rss, dt in ios_stats + test_stats:
        print(f"  {name:30s}: peak_rss={rss:7.1f} MiB  time={dt:6.1f}s")
    print("BUILD_GPU_T117_OK")


if __name__ == "__main__":
    main()
