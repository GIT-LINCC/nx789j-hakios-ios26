#!/usr/bin/env python3
"""Wave 9 / G57 (v83) builder for RedwoodMetal_gpu57 on xiaoxin (cleanly layers on live G56-v82):
  Fixes Resident Evil 4 (RE Engine) & Metal 3 AAA post-logo 0-FPS black screen + primer export:
  1. `metal2vulkan/crates/metal2vulkan-air/src/abi/{keys.rs,args.rs,tests.rs}`:
     Accept Apple AIR metadata key `air.thread_execution_width` (Metal Shading Language official
     synonym for `[[threads_per_simdgroup]]`, emitted by Xcode/iOS metallibs in RE Engine compute
     kernels `CS_MiniClusterCompaction`, `mainCS`, `raster`, etc.), decoding it to
     `Builtin::ThreadsPerSimdgroup`. Previously `metal2vulkan-air` rejected these kernels and
     their argument encoders with `Abi(UnknownKey)`, returning `nil` pipelines and causing
     `[MTLComputeCommandEncoder setComputePipelineState:nil]` -> `command buffer refused: foreign
     compute pipeline` at the first 3D scene frame.
  2. `g1-RedwoodMetalPlugin.mm`:
     - Expand `matchesHeavyGameMarker` to classify AAA iOS Metal 3D titles (RE Engine / Resident
       Evil / Biohazard / Capcom / Death Stranding / Assassin's Creed / Warframe / Metal Gear /
       Divinity) into `AppRenderTier::HeavyGame` (`M2V_BLOCK_MB=16`, `M2V_SHADER_CACHE_MB=192`,
       `MESA_SHADER_CACHE_MAX_SIZE=512M`) instead of `AppMedium`.
     - Bump component ID to `...-g57-v83` and Runtime ID prefix to `g57-` so stale refused/cached
       G56 entries do not carry over.
  3. Linker exports:
     Restore `-Wl,-exported_symbol,_redwood_metal_prime_worker_run` so the isolated
     `/redwood/bin/redwood-metal-primer` daemon resolves its worker entry point cleanly.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g57"
OUT_DIR = GPU_ROOT / "out"
PRE_DIR = GPU_ROOT / ".g57_metal_pre"

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu57"
EXPECTED_G56_COMP = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g56-v82"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g57-v83"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu57.a"
OUT_PATCH = OUT_DIR / "g57-v83-air-tew-aaa-tier.patch"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_IOS_CLANG = "/root/hakios-nx789j/clang-bin/ios-clang"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")
PRIMELIST_G53 = WORK_ROOT / "build-plugin-g53/nx789j_ios26_g53.primelist"

CARGO = "/root/.cargo/bin/cargo"
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LLVM_NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 600, capture: bool = False) -> str:
    print(f"$ {' '.join(cmd)}", flush=True)
    p = subprocess.run(cmd, env=env, timeout=timeout, check=True, capture_output=capture, text=capture)
    return p.stdout if capture else ""


def snapshot_or_restore(path: Path, key: str) -> str:
    PRE_DIR.mkdir(parents=True, exist_ok=True)
    snap = PRE_DIR / key
    if not snap.exists():
        snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, snap)
    else:
        shutil.copy2(snap, path)
    return path.read_text(encoding="utf-8")


def replace_once(text: str, old: str, new: str, label: str) -> str:
    cnt = text.count(old)
    assert cnt == 1, f"{label}: expected 1 match, got {cnt}"
    return text.replace(old, new, 1)


def patch_keys_rs(src: str) -> str:
    src = replace_once(
        src,
        "    ThreadsPerSimdgroup,\n",
        "    ThreadsPerSimdgroup,\n    ThreadExecutionWidth,\n",
        "keys.rs enum ThreadExecutionWidth",
    )
    src = replace_once(
        src,
        '    ("air.threads_per_simdgroup", Key::ThreadsPerSimdgroup),\n',
        '    ("air.threads_per_simdgroup", Key::ThreadsPerSimdgroup),\n'
        '    ("air.thread_execution_width", Key::ThreadExecutionWidth),\n',
        "keys.rs KEYS table ThreadExecutionWidth",
    )
    src = replace_once(
        src,
        '            b"air.threads_per_simdgroup" => Key::ThreadsPerSimdgroup,\n',
        '            b"air.threads_per_simdgroup" => Key::ThreadsPerSimdgroup,\n'
        '            b"air.thread_execution_width" => Key::ThreadExecutionWidth,\n',
        "keys.rs Key::parse ThreadExecutionWidth",
    )
    src = replace_once(
        src,
        '            Key::ThreadsPerSimdgroup => "air.threads_per_simdgroup",\n',
        '            Key::ThreadsPerSimdgroup => "air.threads_per_simdgroup",\n'
        '            Key::ThreadExecutionWidth => "air.thread_execution_width",\n',
        "keys.rs Key::name ThreadExecutionWidth",
    )
    return src


def patch_args_rs(src: str) -> str:
    return replace_once(
        src,
        "            Key::ThreadsPerSimdgroup => builtin(self.meter, Builtin::ThreadsPerSimdgroup)?,\n",
        "            Key::ThreadsPerSimdgroup | Key::ThreadExecutionWidth => {\n"
        "                builtin(self.meter, Builtin::ThreadsPerSimdgroup)?\n"
        "            }\n",
        "args.rs map ThreadExecutionWidth -> Builtin::ThreadsPerSimdgroup",
    )


def patch_abi_tests_rs(src: str) -> str:
    addition = """
#[test]
fn thread_execution_width_decodes_as_threads_per_simdgroup() {
    use O::{I, S};
    let rt: &[O<'_>] = &[S("air.render_target"), I(0), I(0)];
    let k = single_io("air.kernel", &[I(0), S("air.thread_execution_width")], None)
        .expect("kernel air.thread_execution_width must decode");
    assert_eq!(k.entries[0].params[0].role, ParamRole::Builtin(Builtin::ThreadsPerSimdgroup));
    let f = single_io(
        "air.fragment",
        &[I(0), S("air.thread_execution_width")],
        Some(rt),
    )
    .expect("fragment air.thread_execution_width must decode");
    assert_eq!(f.entries[0].params[0].role, ParamRole::Builtin(Builtin::ThreadsPerSimdgroup));
}
"""
    if "thread_execution_width_decodes_as_threads_per_simdgroup" in src:
        return src
    return src + addition


def patch_plugin_mm(src: str) -> str:
    src = replace_once(src, EXPECTED_G56_COMP, COMPONENT_ID, "plugin component ID")
    src = replace_once(src, "G56-v82", "G56-v82+G57-v83", "plugin log tag G57-v83")
    src = replace_once(
        src,
        '        "roblox", "godot", "dolphin", "ppsspp", "retroarch",\n    };',
        '        "roblox", "godot", "dolphin", "ppsspp", "retroarch",\n'
        '        "resident evil", "biohazard", "re4", "re2", "re3", "re7", "village",\n'
        '        "capcom", "death stranding", "assassin", "warframe", "metal gear", "divinity",\n    };',
        "plugin matchesHeavyGameMarker AAA Metal games",
    )
    return src


def compute_runtime_id() -> str:
    h = hashlib.sha256()
    inputs = (
        sorted((AM_DIR / "bridge").glob("*.rs"))
        + [
            AM_DIR / "shaders/rotate_surface.ll",
            M2V_DIR / "crates/metal2vulkan-air/src/abi/keys.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/abi/args.rs",
        ]
    )
    for p in inputs:
        h.update(p.name.encode("utf-8"))
        h.update(p.read_bytes())
    return "g57-" + h.hexdigest()[:12]


def bridge_env(rid: str, *, for_ios: bool, jobs: int) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = "/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = COMPONENT_ID
    env["NMB_FIXTURE_AIR"] = str(BB_DIR / "runtime_examples.air")
    env["NMB_FC_AIR"] = str(BB_DIR / "function_constant.air")
    env["NMB_YCBCR_AIR"] = str(BB_DIR / "ycbcr_convert.air")
    env["NMB_SCANOUT_AIR"] = str(BB_DIR / "scanout_convert.air")
    env["NMB_ROTATE_AIR"] = str(BB_DIR / "rotate_surface.air")
    if for_ios:
        env["CC_arm64e_apple_ios_pauth"] = RO_IOS_CLANG
        env["AR_arm64e_apple_ios_pauth"] = "/opt/unixnu-linux/CommandLineTools/usr/bin/ar"
        env["CARGO_TARGET_ARM64E_APPLE_IOS_PAUTH_LINKER"] = RO_IOS_CLANG
        env["SDKROOT"] = str(RO_SDK)
    return env


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)
    assert "RedwoodMetal_gpu56" in preserved, "Missing RedwoodMetal_gpu56!"

    all_diffs: list[str] = []
    patches = [
        (M2V_DIR / "crates/metal2vulkan-air/src/abi/keys.rs", "metal2vulkan-air/src/abi/keys.rs", patch_keys_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/abi/args.rs", "metal2vulkan-air/src/abi/args.rs", patch_args_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/abi/tests.rs", "metal2vulkan-air/src/abi/tests.rs", patch_abi_tests_rs),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm),
    ]
    for path, key, fn in patches:
        old = snapshot_or_restore(path, key)
        new = fn(old)
        path.write_text(new, encoding="utf-8", newline="\n")
        all_diffs.extend(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                f"a/{key}",
                f"b/{key}",
                n=3,
            )
        )

    OUT_PATCH.write_text("".join(all_diffs), encoding="utf-8", newline="\n")
    print(f"Exported {OUT_PATCH} ({OUT_PATCH.stat().st_size:,} B)", flush=True)

    rid = compute_runtime_id()
    print(f"Computed deterministic Runtime ID = {rid}", flush=True)

    if not args.skip_tests:
        env_host = bridge_env(rid, for_ios=False, jobs=4)
        print("=== [TEST 1/2] metal2vulkan-air ABI unit tests (incl. air.thread_execution_width) ===", flush=True)
        run(
            [
                CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan-air",
                "--lib", "abi::tests",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )
        print("=== [TEST 2/2] AdrenoMetal bridge unit tests (incl. G56 M4 rotation + AIR->SPIR-V) ===", flush=True)
        run(
            [
                CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(BB_DIR / "Cargo.toml"),
                "--lib",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )

    print("=== [BUILD] arm64e PAC00 Rust Bridge + Objective-C++ Frontend + Bundle Link ===", flush=True)
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env_ios = bridge_env(rid, for_ios=True, jobs=4)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j4", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env_ios,
        timeout=600,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g57.primelist"
    shutil.copy2(PRIMELIST_G53, primelist_path)

    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(RO_GEN_DIR), "-I", str(RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_redwood_metal_prime_worker_run",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ],
        timeout=180,
    )
    run([STRIP, "-x", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)

    nm_out = run([LLVM_NM, "-gU", str(OUT_BIN)], capture=True)
    assert "_redwood_metal_prime_worker_run" in nm_out, f"Missing exported prime worker symbol:\n{nm_out}"
    print("  exported symbol OK: _redwood_metal_prime_worker_run", flush=True)

    raw = OUT_BIN.read_bytes()
    for m in [b"G57-v83", b"rotate_turn_fragment", b"air.thread_execution_width", b"resident evil"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu57"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"Runtime ID = {rid}", flush=True)
    print(f"SHA256 RedwoodMetal_gpu57 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU57_V83_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
