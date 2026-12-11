#!/usr/bin/env python3
"""v59 Wave 59 RedwoodMetal_gpu41 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu40` (preserving all `gpu39` compute optimizations
and `gpu40` M40-1 `isComplete`/`isPurgeable` + M40-2 `usage == 0` write-swizzle strip):

  - M41-1 (`metal2vulkan-air/src/intrinsics/math.rs`):
      Recognizes `air.mad.<T>` and `air.fast_mad.<T>` (float/half scalar & vector) in `Math`
      `TABLE`, mapping directly to `MathFn::Fma` (`Shape::Same(3)` -> Vulkan `GLSL.std.450 Fma`
      `Route::Native` / `Route::F16Native`) with zero public API changes (`api_signatures.tsv`
      unchanged).
      Apple's iOS 26.6.2 `libGLVMPlugin.dylib` lowers GLSL `mat4 * vec4`, `mat3 * vec3`, and
      multiply-add expressions (including Bilibili `BGROffscreenRender`'s `yuv420sp_vtb` YUV->RGB
      shader and vertex transform `#main`) to `air.mad.v4f32` / `air.mad.v3f16` / `air.mad.v4f16`.
      Previously `metal2vulkan-air` rejected every call with `Unsupported(UnknownIntrinsic)` on
      every frame, leaving all offscreen video BGRA targets black (`0x00`) and stalling the
      render thread at 155% CPU re-translating the uncached failed pipeline 30-40x/sec.
  - M41-2 (`metal2vulkan-air/src/container/mtlb.rs`):
      Supports legacy `MTLB` format `< (2, 2)` (e.g. `MTLB v2.1` / AIR `1.6` / MSL `1.0`, such
      as Bilibili's `uam_default.metallib`) where Apple's toolchain omitted the `MDSZ` tag:
      derives each function's bitcode span from consecutive `OFFT` bitcode offsets (up to
      `header.bitcode.end()`) and still enforces disjoint ranges and strict SHA-256 `HASH`
      verification. `MTLB >= (2, 2)` continues to require `MDSZ` (`ContainerError::MissingTag`).
  - M41-3 (`g1-RedwoodMetalPlugin.mm`):
      Updates component ID to `g41-v59` and boot banner to `+G41-v59`.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g41-v59"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = GPU_ROOT / "out"
SNAP_DIR = GPU_ROOT / ".g41_metal_pre"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")
PRIMELIST_G39 = WORK_ROOT / "build-plugin-g39-v59/nx789j_ios26_g39.primelist"
LLVM24_AS_SHIM = WORK_ROOT / "llvm24-as"
LAVAPIPE_ICD = Path("/usr/share/vulkan/icd.d/lvp_icd.json")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"

BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu41.a"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu41"
OUT_M2V_PATCH = OUT_DIR / "g41-v59-metal2vulkan-glir-mad-mtlb21.patch"
OUT_PL_PATCH = OUT_DIR / "g41-v59-plugin.patch"

EXPECTED_G40_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g40-v59"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g41-v59"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], env: dict[str, str] | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        print(f"[FAIL] rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}", file=sys.stderr)
        sys.exit(r.returncode)
    if not capture and r.stdout.strip():
        print(r.stdout.strip(), flush=True)
    return r.stdout


def replace_once(src: str, old: str, new: str, label: str) -> str:
    n = src.count(old)
    if n != 1:
        raise RuntimeError(f"Anchor mismatch for {label}: expected 1 occurrence, found {n}")
    return src.replace(old, new, 1)


def write_if_changed(path: Path, text: str) -> None:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return
    path.write_text(text, encoding="utf-8", newline="\n")


def emit_unified_diff(orig_path: Path, new_path: Path, rel_name: str) -> str:
    a = orig_path.read_text(encoding="utf-8").splitlines(keepends=True)
    b = new_path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, fromfile=f"a/{rel_name}", tofile=f"b/{rel_name}"))


def snapshot_and_restore(files: list[tuple[Path, str]]) -> dict[str, Path]:
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    snaps: dict[str, Path] = {}
    for dst, rel in files:
        assert dst.is_file(), f"Missing target file: {dst}"
        snap = SNAP_DIR / rel.replace("/", "__")
        if not snap.is_file():
            shutil.copy2(dst, snap)
        else:
            write_if_changed(dst, snap.read_text(encoding="utf-8"))
        snaps[rel] = snap
    return snaps


def patch_math_rs(src: str) -> str:
    return replace_once(
        src,
        '        ("fma", F(M::Fma), Same(3)),',
        '        ("fma", F(M::Fma), Same(3)),\n'
        '        // M41-1: Apple libGLVMPlugin lowers GLSL matrix-vector multiply-adds to `air.mad.<T>`.\n'
        '        ("mad", F(M::Fma), Same(3)),',
        "M41-1 math.rs air.mad TABLE entry",
    )


def patch_intrinsics_tests_rs(src: str) -> str:
    src = replace_once(
        src,
        '        "air.mad_hi.s.i32",',
        '        "air.mad.f32",\n'
        '        "air.mad.v4f32",\n'
        '        "air.mad.v3f16",\n'
        '        "air.mad.v4f16",\n'
        '        "air.fast_mad.v4f32",\n'
        '        "air.mad_hi.s.i32",',
        "M41-1 intrinsics/tests.rs air.mad samples",
    )
    tail_test = """
#[test]
fn air_mad_parses_as_fma_and_rejects_invalid_types() {
    use super::math::{Math, MathFn, Precision};
    use super::ty::{Elem, NumTy};
    for (name, prec, elem, lanes) in [
        ("air.mad.f32", Precision::Precise, Elem::F32, 1),
        ("air.mad.v2f32", Precision::Precise, Elem::F32, 2),
        ("air.mad.v3f32", Precision::Precise, Elem::F32, 3),
        ("air.mad.v4f32", Precision::Precise, Elem::F32, 4),
        ("air.mad.f16", Precision::Precise, Elem::F16, 1),
        ("air.mad.v3f16", Precision::Precise, Elem::F16, 3),
        ("air.mad.v4f16", Precision::Precise, Elem::F16, 4),
        ("air.fast_mad.v4f32", Precision::Fast, Elem::F32, 4),
        ("air.fast_mad.v4f16", Precision::Fast, Elem::F16, 4),
    ] {
        assert_eq!(
            AirIntrinsic::parse(name),
            Some(AirIntrinsic::Math(Math {
                f: MathFn::Fma,
                precision: prec,
                ty: NumTy { elem, lanes },
            })),
            "{name}"
        );
    }
    for bad in ["air.mad.f64", "air.mad.i32", "air.mad.s.i32", "air.mad.u.v4i32"] {
        assert_eq!(AirIntrinsic::parse(bad), None, "{bad}");
    }
}
"""
    return src + tail_test


def patch_mtlb_rs(src: str) -> str:
    # 1. Add optional bitcode_size to Parsed so v2.1 (header.version < (2, 2)) can derive spans.
    src = replace_once(
        src,
        """struct Parsed<'a> {
    function: LibraryFunction<'a>,
    /// The function-table entry.
    entry: u64,
    /// The function's bitcode.
    bitcode_start: u64,
    /// `OFFT`'s public-metadata offset, relative to the section.
    public_at: u64,
    /// `OFFT`'s private-metadata offset, relative to the section.
    private_at: u64,
}""",
        """struct Parsed<'a> {
    function: LibraryFunction<'a>,
    /// The function-table entry.
    entry: u64,
    /// The function's bitcode.
    bitcode_start: u64,
    /// Explicit `MDSZ` size when present (`None` only in legacy MTLB `< (2, 2)`).
    bitcode_size: Option<u64>,
    /// `OFFT`'s public-metadata offset, relative to the section.
    public_at: u64,
    /// `OFFT`'s private-metadata offset, relative to the section.
    private_at: u64,
}""",
        "M41-2a mtlb.rs Parsed struct",
    )

    # 2. Allow missing MDSZ strictly for header.version < (2, 2); keep MissingTag for >= (2, 2).
    src = replace_once(
        src,
        """    let missing = || container_error(ContainerError::MissingTag, entry);
    let (public_at, private_at, bitcode_at) = offsets.ok_or_else(missing)?;
    let size = size.ok_or_else(missing)?;
    let (air_version, language_version) = versions.ok_or_else(missing)?;

    let bitcode_start = header
        .bitcode
        .offset
        .checked_add(bitcode_at)
        .ok_or_else(|| container_error(ContainerError::BadOffset, entry))?;
    let bitcode = bitcode_start
        .checked_add(size)
        .map(|e| (bitcode_start, e))
        .filter(|(_, e)| *e <= header.bitcode.end())
        .and_then(|(s, e)| Some((usize::try_from(s).ok()?, usize::try_from(e).ok()?)))
        .and_then(|(s, e)| file.get(s..e))
        .ok_or_else(|| container_error(ContainerError::BadOffset, entry))?;
    Ok(Parsed {
        function: LibraryFunction {
            name: name.ok_or_else(missing)?,
            stage: stage.ok_or_else(missing)?,
            hash: hash.ok_or_else(missing)?,
            air_version,
            language_version,
            bitcode,
            public: FunctionPublicMetadata::default(),
            private: Vec::new(),
            raw_tags,
        },
        entry,
        bitcode_start,
        public_at,
        private_at,
    })""",
        """    let missing = || container_error(ContainerError::MissingTag, entry);
    let (public_at, private_at, bitcode_at) = offsets.ok_or_else(missing)?;
    let allow_omitted_mdsz = header.version < (2, 2);
    if size.is_none() && !allow_omitted_mdsz {
        return Err(missing());
    }
    let (air_version, language_version) = versions.ok_or_else(missing)?;

    let bitcode_start = header
        .bitcode
        .offset
        .checked_add(bitcode_at)
        .filter(|s| *s <= header.bitcode.end())
        .ok_or_else(|| container_error(ContainerError::BadOffset, entry))?;
    let bitcode = match size {
        Some(sz) => bitcode_start
            .checked_add(sz)
            .map(|e| (bitcode_start, e))
            .filter(|(_, e)| *e <= header.bitcode.end())
            .and_then(|(s, e)| Some((usize::try_from(s).ok()?, usize::try_from(e).ok()?)))
            .and_then(|(s, e)| file.get(s..e))
            .ok_or_else(|| container_error(ContainerError::BadOffset, entry))?,
        None => &[],
    };
    Ok(Parsed {
        function: LibraryFunction {
            name: name.ok_or_else(missing)?,
            stage: stage.ok_or_else(missing)?,
            hash: hash.ok_or_else(missing)?,
            air_version,
            language_version,
            bitcode,
            public: FunctionPublicMetadata::default(),
            private: Vec::new(),
            raw_tags,
        },
        entry,
        bitcode_start,
        bitcode_size: size,
        public_at,
        private_at,
    })""",
        "M41-2b mtlb.rs function() legacy MDSZ gate",
    )

    # 3. Resolve omitted MDSZ spans before disjointness & SHA-256 HASH checks.
    src = replace_once(
        src,
        """    // Function bitcode ranges are disjoint, so verifying every hash is linear in the file size. A""",
        """    // M41-2: Legacy MTLB < (2, 2) (e.g. v2.1 / AIR 1.6) omits `MDSZ`; derive each entry's
    // span from its `OFFT` bitcode offset to the next strictly larger offset (or bitcode end),
    // then verify disjointness and SHA-256 `HASH` identically to modern libraries.
    if parsed.iter().any(|p| p.bitcode_size.is_none()) {
        let mut starts: Vec<u64> = parsed.iter().map(|p| p.bitcode_start).collect();
        starts.sort_unstable();
        starts.dedup();
        let bc_end = header.bitcode.end();
        for p in &mut parsed {
            if p.bitcode_size.is_none() {
                let end = starts
                    .iter()
                    .copied()
                    .find(|&s| s > p.bitcode_start)
                    .unwrap_or(bc_end);
                if end <= p.bitcode_start || end > bc_end {
                    return Err(container_error(ContainerError::BadOffset, p.entry));
                }
                let (s, e) = (
                    usize::try_from(p.bitcode_start)
                        .map_err(|_| container_error(ContainerError::BadOffset, p.entry))?,
                    usize::try_from(end)
                        .map_err(|_| container_error(ContainerError::BadOffset, p.entry))?,
                );
                p.function.bitcode = file
                    .get(s..e)
                    .ok_or_else(|| container_error(ContainerError::BadOffset, p.entry))?;
            }
        }
    }

    // Function bitcode ranges are disjoint, so verifying every hash is linear in the file size. A""",
        "M41-2c mtlb.rs resolve legacy bitcode spans",
    )
    return src


def patch_container_tests_rs(src: str) -> str:
    extra = """
#[test]
fn metallib_v21_without_mdsz_derives_span_and_verifies_hash() {
    let mut b = sample();
    b.version = (2, 1);
    b.extended.clear();
    b.no_extended_header = true;
    for f in &mut b.functions {
        f.omit.push(*b"MDSZ");
    }
    let bytes = b.build();
    let lib = metallib(&bytes);
    assert_eq!(lib.header.version, (2, 1));
    assert_eq!(lib.functions.len(), 3);
    assert_eq!(lib.functions[0].bitcode, b.functions[0].bitcode.as_slice());
    assert_eq!(lib.functions[1].bitcode, b.functions[1].bitcode.as_slice());
    assert_eq!(lib.functions[2].bitcode, b.functions[2].bitcode.as_slice());

    // Tampering a bitcode byte in v2.1 without MDSZ must still fail SHA-256 verification.
    let mut bad = bytes.clone();
    let bc_off = u64::from_le_bytes(bad[72..80].try_into().unwrap()) as usize;
    bad[bc_off] ^= 0xff;
    assert_eq!(container_kind(&parse(&bad).unwrap_err()), ContainerError::HashMismatch);

    // Modern MTLB >= (2, 2) must still strictly reject omitted MDSZ.
    let mut b22 = sample();
    b22.version = (2, 2);
    b22.functions[0].omit.push(*b"MDSZ");
    assert_eq!(
        container_kind(&parse(&b22.build()).unwrap_err()),
        ContainerError::MissingTag
    );
}
"""
    return src + extra


def patch_plugin(src: str) -> str:
    src = replace_once(src, EXPECTED_G40_COMP, COMPONENT_ID, "M41-3 component ID")
    src = replace_once(src, "+G40-v59", "+G40-v59+G41-v59", "M41-3 banner")
    return src


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True, timeout=30)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True, timeout=30)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 4) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env.pop("METAL2VULKAN_FB_GMEM", None)
    env.pop("NATIVE_METAL_COMPUTE_BARRIER_TG_CAP", None)
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTUP_TOOLCHAIN"] = "nightly-x86_64-unknown-linux-gnu"
    env["METAL2VULKAN_LLVM_AS"] = str(LLVM24_AS_SHIM)
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/cc"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["RAYON_NUM_THREADS"] = "2"
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = COMPONENT_ID
    env["NMB_FIXTURE_AIR"] = str(BB_DIR / "runtime_examples.air")
    env["NMB_FC_AIR"] = str(BB_DIR / "function_constant.air")
    env["NMB_SCANOUT_AIR"] = str(BB_DIR / "scanout_convert.air")
    env["NMB_YCBCR_AIR"] = str(BB_DIR / "ycbcr_convert.air")
    env["NMB_ROTATE_AIR"] = str(BB_DIR / "rotate_surface.air")
    if for_ios:
        env["IPHONEOS_DEPLOYMENT_TARGET"] = "26.0"
        env["PAUTHTEST_SYSROOT"] = str(RO_SDK)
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


def run_host_tests(rid: str) -> None:
    env_host = bridge_env(rid, for_ios=False, jobs=4)
    print("=== [TEST 1/4] metal2vulkan-air intrinsics/container/bitcode/abi/float_folds tests ===", flush=True)
    for filt in ["intrinsics::", "container::", "bitcode::", "abi::", "float_folds"]:
        run(
            [CARGO, "test", "-j4", "--offline",
             "--manifest-path", str(M2V_DIR / "Cargo.toml"),
             "-p", "metal2vulkan-air", filt,
             "--target-dir", str(HOST_TARGET_DIR)],
            env=env_host, timeout=300,
        )

    print("=== [TEST 2/4] metal2vulkan float_call_notes, arith, api_signatures & compute regressions ===", flush=True)
    for filt in [
        "engine_float_call_notes",
        "engine_identity_contain",
        "api_signatures",
    ]:
        run(
            [CARGO, "test", "-j4", "--offline",
             "--manifest-path", str(M2V_DIR / "Cargo.toml"),
             "-p", "metal2vulkan", filt,
             "--target-dir", str(HOST_TARGET_DIR)],
            env=env_host, timeout=300,
        )

    print("=== [TEST 3/4] AdrenoMetal bridge unit tests ===", flush=True)
    run(
        [CARGO, "test", "-j4", "--offline",
         "--manifest-path", str(BB_DIR / "Cargo.toml"),
         "--lib",
         "--target-dir", str(HOST_TARGET_DIR)],
        env=env_host, timeout=300,
    )

    print("=== [TEST 4/4] Real Bilibili 40x GLIR + uam_default.metallib corpus validation ===", flush=True)
    corpus_dir = Path("/tmp/all_shaders/native-metal-shaders")
    uam_path = Path("/tmp/uam_default.metallib")
    if corpus_dir.is_dir() and uam_path.is_file():
        # Write a tiny integration test in a temp cargo example or run via python+rustc? Even cleaner:
        # invoke a small standalone test crate in /tmp/g41_corpus_check reusing HOST_TARGET_DIR!
        chk = Path("/tmp/g41_corpus_check")
        (chk / "src").mkdir(parents=True, exist_ok=True)
        (chk / "Cargo.toml").write_text(
            f'[package]\nname = "g41_corpus_check"\nversion = "0.1.0"\nedition = "2024"\n\n'
            f'[dependencies]\nmetal2vulkan-air = {{ path = "{M2V_DIR}/crates/metal2vulkan-air" }}\n'
            f'metal2vulkan = {{ path = "{M2V_DIR}/crates/metal2vulkan" }}\n',
            encoding="utf-8",
        )
        (chk / "src/main.rs").write_text(
            r'''use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use metal2vulkan::library::Library as M2vLibrary;
use metal2vulkan_air::budget::{Budget, Meter};
use metal2vulkan_air::container::{Library as AirContainer, parse as parse_container};
use metal2vulkan_air::{SpecRequest, decode, specialize};

fn make_req(entry: &str) -> SpecRequest {
    SpecRequest {
        entry: entry.to_owned(),
        constants: BTreeMap::new(),
        call_stack_depth: 0,
        open_cl_mode: false,
        open_cl_lines: BTreeSet::new(),
    }
}

fn main() {
    let budget = Budget::standard();

    // 1. Verify uam_default.metallib (MTLB v2.1 without MDSZ) parses & passes SHA-256 verification
    let uam = fs::read("/tmp/uam_default.metallib").expect("read uam_default.metallib");
    let ml = match parse_container(&uam).expect("M41-2 parse uam_default.metallib failed") {
        AirContainer::Metallib(ml) => ml,
        other => panic!("expected Metallib, got {:?}", other),
    };
    assert_eq!(ml.header.version, (2, 1));
    assert_eq!(ml.functions.len(), 4);
    let uam_lib = M2vLibrary::from_metallib(&uam).expect("Library::from_metallib(uam) failed");
    assert_eq!(uam_lib.functions().count(), 4);
    println!("CORPUS uam_default.metallib: 4/4 functions parsed & SHA-256 verified OK");

    // 2. Verify ALL GLIR .reply files (skipping pre-GLV3 unnormalized cache relics)
    let mut glir_ok = 0usize;
    let mut pre_glv3 = 0usize;
    let mut mad_ok = 0usize;
    let mut other_err = 0usize;
    let mut entries: Vec<_> = fs::read_dir("/tmp/all_shaders/native-metal-shaders")
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        let data = fs::read(&path).unwrap();
        if data.len() < 56 || &data[..4] != b"NSC1" { continue; }
        let payload = &data[48..];
        if !payload.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) && !payload.starts_with(b"BC\xc0\xde") {
            continue;
        }
        let lib = match M2vLibrary::from_air(payload) {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("{:?}", e);
                if msg.contains("air.language_version") || msg.contains("air.compile_options") {
                    pre_glv3 += 1;
                    continue;
                }
                eprintln!("ERR from_air {:?}: {}", path.file_name(), msg);
                other_err += 1;
                continue;
            }
        };
        let names: Vec<String> = lib.functions().map(|f| f.name.to_owned()).collect();
        let mod_bc = match parse_container(payload).expect("parse_container GLIR") {
            AirContainer::Module(m) => m.stream,
            other => panic!("expected Module, got {:?}", other),
        };
        let mut m = Meter::new(&budget);
        let d = decode(mod_bc, &mut m)
            .unwrap_or_else(|e| panic!("decode failed on {:?}: {:?}", path.file_name(), e));
        let sym_dbg = format!("{:?}", d.module.symbols());
        let has_mad = sym_dbg.contains("[97, 105, 114, 46, 109, 97, 100, 46");
        let req = make_req(&names[0]);
        match specialize(d, &req, &mut m) {
            Ok(_) => {
                glir_ok += 1;
                if has_mad { mad_ok += 1; }
            }
            Err(e) => {
                eprintln!("ERR specialize {:?} ({}): {:?}", path.file_name(), names[0], e);
                other_err += 1;
            }
        }
    }
    println!("CORPUS GLIR: {glir_ok} normalized OK ({mad_ok} air.mad.* resolved!), {pre_glv3} pre-GLV3 relics skipped, {other_err} unexpected errors");
    assert_eq!(other_err, 0, "unexpected GLIR failures!");
    assert!(glir_ok >= 35 && mad_ok >= 7, "expected >=35 GLIR & >=7 air.mad, got {glir_ok}/{mad_ok}");
}
''',
            encoding="utf-8",
        )
        # Note: copy Cargo.lock from M2V_DIR so --offline resolves identically
        shutil.copy2(M2V_DIR / "Cargo.lock", chk / "Cargo.lock")
        run(
            [CARGO, "run", "-j4", "--offline",
             "--manifest-path", str(chk / "Cargo.toml"),
             "--target-dir", str(HOST_TARGET_DIR)],
            env=env_host, timeout=180,
        )
    else:
        print("  (skipping live corpus check: /tmp/all_shaders or /tmp/uam_default.metallib absent)", flush=True)


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=4)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j4", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env, timeout=600,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.is_file(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)
    return BRIDGE_A


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tests-only", action="store_true")
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)

    math_rs = M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/math.rs"
    itests_rs = M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/tests.rs"
    mtlb_rs = M2V_DIR / "crates/metal2vulkan-air/src/container/mtlb.rs"
    ctests_rs = M2V_DIR / "crates/metal2vulkan-air/src/container/tests.rs"
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"

    # Sanity check M40-1 & M40-2 are present in NativeBridgeMetalFrontend.mm
    fe_src = fe_mm.read_text(encoding="utf-8")
    assert "M40-2:" in fe_src and "_inFlightUses" in fe_src, "NativeBridgeMetalFrontend.mm missing M40-1/M40-2!"

    snaps = snapshot_and_restore([
        (math_rs, "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/math.rs"),
        (itests_rs, "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs"),
        (mtlb_rs, "metal2vulkan/crates/metal2vulkan-air/src/container/mtlb.rs"),
        (ctests_rs, "metal2vulkan/crates/metal2vulkan-air/src/container/tests.rs"),
        (plugin_mm, "g1-RedwoodMetalPlugin.mm"),
    ])

    write_if_changed(math_rs, patch_math_rs(math_rs.read_text(encoding="utf-8")))
    write_if_changed(itests_rs, patch_intrinsics_tests_rs(itests_rs.read_text(encoding="utf-8")))
    write_if_changed(mtlb_rs, patch_mtlb_rs(mtlb_rs.read_text(encoding="utf-8")))
    write_if_changed(ctests_rs, patch_container_tests_rs(ctests_rs.read_text(encoding="utf-8")))
    write_if_changed(plugin_mm, patch_plugin(plugin_mm.read_text(encoding="utf-8")))

    m2v_patch = "".join([
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-air/src/intrinsics/math.rs"], math_rs, "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/math.rs"),
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs"], itests_rs, "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs"),
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-air/src/container/mtlb.rs"], mtlb_rs, "metal2vulkan/crates/metal2vulkan-air/src/container/mtlb.rs"),
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-air/src/container/tests.rs"], ctests_rs, "metal2vulkan/crates/metal2vulkan-air/src/container/tests.rs"),
    ])
    OUT_M2V_PATCH.write_text(m2v_patch, encoding="utf-8", newline="\n")
    pl_patch = emit_unified_diff(snaps["g1-RedwoodMetalPlugin.mm"], plugin_mm, "g1-RedwoodMetalPlugin.mm")
    OUT_PL_PATCH.write_text(pl_patch, encoding="utf-8", newline="\n")
    print(f"Emitted patches: {OUT_M2V_PATCH.name} ({len(m2v_patch)} B), {OUT_PL_PATCH.name} ({len(pl_patch)} B)", flush=True)

    rid = compute_runtime_id()
    print(f"Runtime ID (v59 G41): {rid}", flush=True)

    if not args.skip_tests:
        run_host_tests(rid)

    if args.tests_only:
        print("REDWOOD_METAL_GPU41_V59_TESTS_ONLY_OK")
        return 0

    print("=== [BUILD] arm64e PAC00 Rust Bridge + Objective-C++ Frontend + Bundle Link ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G39.is_file(), f"Missing G39 primelist: {PRIMELIST_G39}"
    primelist_path = BP_DIR / "nx789j_ios26_g41.primelist"
    shutil.copy2(PRIMELIST_G39, primelist_path)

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
            str(RO_PM4_O), str(fe_o), str(pl_o), str(bridge_a),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ],
        timeout=180,
    )
    run([STRIP, "-x", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)], timeout=60)

    ft = run(["file", str(OUT_BIN)], capture=True, timeout=30).strip()
    assert "arm64e" in ft, ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True, timeout=30)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True, timeout=30)
    assert "__primelist" in sect
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True, timeout=30)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"+G40-v59+G41-v59",
        rid.encode("ascii"),
        COMPONENT_ID.encode("ascii"),
        b"isComplete",
        b"isPurgeable",
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu41"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)

    print(f"Runtime ID = {rid}")
    print(f"SHA256 RedwoodMetal_gpu41 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU41_V59_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
