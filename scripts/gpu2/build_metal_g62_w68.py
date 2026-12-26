#!/usr/bin/env python3
"""Build RedwoodMetal_gpu62 (Wave-68 zero-copy read-only mmap metallib loader).

Root cause fixed (proven by live Wuthering Waves v4.0.1 spindump + footprint on Wave-68r2):
  Wuthering Waves caches 17+ ~128 MiB `.metallib` shader libraries (~2.2 GiB total) under
  `Library/Caches/Metallibs/CacheV1/`. Previously:
    1. `NativeBridgeMetalFrontend.mm` `newLibraryWithFile:` used `NSDataReadingMappedIfSafe`,
       which fell back to `read()` into anonymous `MALLOC_LARGE` on `/private/var` (HFS+)
       and retained it in `NBLibrary.storage`.
    2. `metal2vulkan::library::Library` (`LibraryInner.bytes: Box<[u8]>`) then copied the
       entire 128 MiB slice a SECOND time into Rust heap (`MALLOC_LARGE`), doubling 2.2 GiB
       into +3.68 GiB of unpurgeable anonymous RAM (4.93 GiB footprint -> Jetsam OOM kill).
    3. `NmbLibrary` duplicated every function name into a second `Vec<String>` (~170k strings).

Fix:
  1. `metal2vulkan::library::Library`: introduce `LibraryBytes::{Owned, Shared}` + additive
     `Library::from_metallib_shared` / `Library::from_air_shared` (zero-copy `Arc<dyn AsRef<[u8]> + Send + Sync>`
     with sub-slice `Range<usize>` so even Mach-O universal fat metallibs need zero copy).
  2. `AdrenoMetal/bridge`: add `nmb_library_new_external` with unconditional RAII release callback
     (panic/error-safe, zero leak, zero UAF even if Rust `Function`/pipeline outlives `NBLibrary`),
     and remove redundant `Vec<String>` duplication from `NmbLibrary`.
  3. `AdrenoMetal/NativeBridgeMetalFrontend.mm`: map regular files >= 64 KiB directly with
     `mmap(PROT_READ, MAP_PRIVATE)` (`NBMmappedStorage`), `madvise(MADV_SEQUENTIAL)` during
     parse/hash, and `madvise(MADV_RANDOM)` + `madvise(MADV_DONTNEED)` immediately after parse so
     clean file-backed pages add 0 B to `MALLOC_LARGE` / `phys_footprint`; also pass
     `dispatch_data_t` zero-copy in `newLibraryWithData:` via symmetric ARC `objc_retain`/`objc_release`.
  4. `g1-RedwoodMetalPlugin.mm`: add `/Frameworks/UnrealEngine.framework` to
     `hasHeavyGameEngineFramework` so modern UE4/5 iOS games (`Client.app`) receive HeavyGame
     cache/reserve sizing.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g62"
OUT_DIR = GPU_ROOT / "out"
PRE_DIR = GPU_ROOT / ".g62_metal_pre"

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu62"
EXPECTED_G60_COMP = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g60-v86"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g62-w68"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu62.a"
OUT_PATCH = OUT_DIR / "g62-w68-mmap-metallib.patch"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_IOS_CLANG = "/root/hakios-nx789j/clang-bin/ios-clang"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")
PRIMELIST_G60 = WORK_ROOT / "build-plugin-g60/nx789j_ios26_g60.primelist"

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
    return snap.read_text(encoding="utf-8")


def replace_once(text: str, old: str, new: str, label: str) -> str:
    cnt = text.count(old)
    assert cnt == 1, f"{label}: expected 1 match, got {cnt}"
    return text.replace(old, new, 1)


def patch_function_rs(src: str) -> str:
    src = replace_once(
        src,
        """#[derive(Debug, PartialEq, Eq)]
struct LibraryInner {
    bytes: Box<[u8]>,
    content_hash: Hash256,
    functions: Vec<FunctionEntry>,
    /// What a metallib says of dynamic libraries; a bare module says nothing.
    dynamic: Dynamic,
}""",
        """/// Immutable backing bytes for a [`Library`]: either a heap-owned slice or a caller-owned
/// shared buffer (such as a read-only file `mmap` or retained `dispatch_data_t`) viewed through
/// `range`.
enum LibraryBytes {
    Owned(Box<[u8]>),
    Shared {
        owner: Arc<dyn AsRef<[u8]> + Send + Sync>,
        range: Range<usize>,
    },
}

impl LibraryBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            LibraryBytes::Owned(b) => b,
            LibraryBytes::Shared { owner, range } => &owner.as_ref().as_ref()[range.clone()],
        }
    }
}

impl std::ops::Deref for LibraryBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::fmt::Debug for LibraryBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LibraryBytes")
            .field(&self.as_slice().len())
            .finish()
    }
}

impl PartialEq for LibraryBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for LibraryBytes {}

#[derive(Debug, PartialEq, Eq)]
struct LibraryInner {
    bytes: LibraryBytes,
    content_hash: Hash256,
    functions: Vec<FunctionEntry>,
    /// What a metallib says of dynamic libraries; a bare module says nothing.
    dynamic: Dynamic,
}""",
        "function.rs LibraryBytes + LibraryInner",
    )

    src = replace_once(
        src,
        """    pub fn from_metallib(bytes: &[u8]) -> Result<Library, Error> {
        crate::pipeline::compile::guarded(|| {
            let (parsed, whole) = parse_hashed(bytes);
            match parsed? {
                Container::Metallib(ml) => from_metallib(&ml, whole),
                Container::Module(_) => Err(InputError::new(
                    InputErrorKind::Container(ContainerError::BadMagic),
                    Location::container(0),
                )
                .into()),
            }
        })
    }""",
        """    pub fn from_metallib(bytes: &[u8]) -> Result<Library, Error> {
        crate::pipeline::compile::guarded(|| {
            let (parsed, whole) = parse_hashed(bytes);
            match parsed? {
                Container::Metallib(ml) => from_metallib(&ml, whole),
                Container::Module(_) => Err(InputError::new(
                    InputErrorKind::Container(ContainerError::BadMagic),
                    Location::container(0),
                )
                .into()),
            }
        })
    }

    /// Zero-copy [`Library::from_metallib`] backed by an immutable shared byte owner (e.g. a
    /// read-only file `mmap` or retained `dispatch_data_t`). For universal files, keeps a range
    /// view of the AIR slice inside `bytes` without copying.
    pub fn from_metallib_shared(
        bytes: Arc<dyn AsRef<[u8]> + Send + Sync>,
    ) -> Result<Library, Error> {
        crate::pipeline::compile::guarded(|| {
            let slice = bytes.as_ref().as_ref();
            let (parsed, whole) = parse_hashed(slice);
            match parsed? {
                Container::Metallib(ml) => {
                    let range = range_in(slice, ml.bytes)?;
                    from_metallib_with_storage(
                        &ml,
                        whole,
                        LibraryBytes::Shared {
                            owner: Arc::clone(&bytes),
                            range,
                        },
                    )
                }
                Container::Module(_) => Err(InputError::new(
                    InputErrorKind::Container(ContainerError::BadMagic),
                    Location::container(0),
                )
                .into()),
            }
        })
    }

    /// Zero-copy [`Library::from_air`] backed by an immutable shared byte owner.
    pub fn from_air_shared(
        bytes: Arc<dyn AsRef<[u8]> + Send + Sync>,
    ) -> Result<Library, Error> {
        crate::pipeline::compile::guarded(|| {
            let slice = bytes.as_ref().as_ref();
            match container::parse(slice)? {
                Container::Module(module) => {
                    let range = 0..slice.len();
                    from_module_with_storage(
                        slice,
                        module.hash,
                        LibraryBytes::Shared {
                            owner: Arc::clone(&bytes),
                            range,
                        },
                    )
                }
                Container::Metallib(_) => Err(InputError::new(
                    InputErrorKind::Container(ContainerError::BadMagic),
                    Location::container(0),
                )
                .into()),
            }
        })
    }""",
        "function.rs from_metallib_shared + from_air_shared",
    )

    src = replace_once(
        src,
        """fn from_metallib(ml: &container::Metallib<'_>, whole: Option<Hash256>) -> Result<Library, Error> {
    let bytes = ml.bytes;""",
        """fn from_metallib(ml: &container::Metallib<'_>, whole: Option<Hash256>) -> Result<Library, Error> {
    from_metallib_with_storage(ml, whole, LibraryBytes::Owned(ml.bytes.into()))
}

fn from_metallib_with_storage(
    ml: &container::Metallib<'_>,
    whole: Option<Hash256>,
    storage: LibraryBytes,
) -> Result<Library, Error> {
    let bytes = ml.bytes;""",
        "function.rs from_metallib_with_storage header",
    )

    src = replace_once(
        src,
        """    Ok(Library(Arc::new(LibraryInner {
        bytes: bytes.into(),
        content_hash: whole.unwrap_or_else(|| container::sha256(bytes)),
        functions,
        dynamic,
    })))
}

fn from_module(bytes: &[u8], hash: Hash256) -> Result<Library, Error> {""",
        """    Ok(Library(Arc::new(LibraryInner {
        bytes: storage,
        content_hash: whole.unwrap_or_else(|| container::sha256(bytes)),
        functions,
        dynamic,
    })))
}

fn from_module(bytes: &[u8], hash: Hash256) -> Result<Library, Error> {
    from_module_with_storage(bytes, hash, LibraryBytes::Owned(bytes.into()))
}

fn from_module_with_storage(
    bytes: &[u8],
    hash: Hash256,
    storage: LibraryBytes,
) -> Result<Library, Error> {""",
        "function.rs from_module_with_storage header",
    )

    src = replace_once(
        src,
        """    Ok(Library(Arc::new(LibraryInner {
        bytes: bytes.into(),
        content_hash: hash,
        functions,
        dynamic: Dynamic::none(),
    })))
}""",
        """    Ok(Library(Arc::new(LibraryInner {
        bytes: storage,
        content_hash: hash,
        functions,
        dynamic: Dynamic::none(),
    })))
}""",
        "function.rs from_module_with_storage storage",
    )
    return src


def patch_api_signatures_tsv(src: str) -> str:
    src = replace_once(
        src,
        "method\tmetal2vulkan-runtime::Library::from_air\tpub fn from_air(bytes: &[u8]) -> Result<Library, Error>\n"
        "method\tmetal2vulkan-runtime::Library::from_metallib\tpub fn from_metallib(bytes: &[u8]) -> Result<Library, Error>\n",
        "method\tmetal2vulkan-runtime::Library::from_air\tpub fn from_air(bytes: &[u8]) -> Result<Library, Error>\n"
        "method\tmetal2vulkan-runtime::Library::from_air_shared\tpub fn from_air_shared(bytes: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Result<Library, Error>\n"
        "method\tmetal2vulkan-runtime::Library::from_metallib\tpub fn from_metallib(bytes: &[u8]) -> Result<Library, Error>\n"
        "method\tmetal2vulkan-runtime::Library::from_metallib_shared\tpub fn from_metallib_shared(bytes: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Result<Library, Error>\n",
        "api_signatures.tsv runtime Library shared methods",
    )
    src = replace_once(
        src,
        "method\tmetal2vulkan::library::Library::from_air\tpub fn from_air(bytes: &[u8]) -> Result<Library, Error>\n"
        "method\tmetal2vulkan::library::Library::from_metallib\tpub fn from_metallib(bytes: &[u8]) -> Result<Library, Error>\n",
        "method\tmetal2vulkan::library::Library::from_air\tpub fn from_air(bytes: &[u8]) -> Result<Library, Error>\n"
        "method\tmetal2vulkan::library::Library::from_air_shared\tpub fn from_air_shared(bytes: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Result<Library, Error>\n"
        "method\tmetal2vulkan::library::Library::from_metallib\tpub fn from_metallib(bytes: &[u8]) -> Result<Library, Error>\n"
        "method\tmetal2vulkan::library::Library::from_metallib_shared\tpub fn from_metallib_shared(bytes: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Result<Library, Error>\n",
        "api_signatures.tsv library Library shared methods",
    )
    return src


def patch_library_hash_beside_rs(src: str) -> str:
    addition = """
#[test]
fn shared_metallib_is_zero_copy_equal_and_releases_after_last_function() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct TrackedBytes {
        data: Vec<u8>,
        drops: Arc<AtomicUsize>,
    }
    impl AsRef<[u8]> for TrackedBytes {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }
    impl Drop for TrackedBytes {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    // 1. Thin large metallib (>= HASHED_BESIDE): zero-copy pointer identity + lifetime across Function
    let raw = library_of(64, 32 << 10);
    let owned = Library::from_metallib(&raw).expect("owned parses");
    let drops = Arc::new(AtomicUsize::new(0));
    let backing = Arc::new(TrackedBytes {
        data: raw.clone(),
        drops: Arc::clone(&drops),
    });
    let backing_ptr = backing.data.as_ptr();
    let shared_owner: Arc<dyn AsRef<[u8]> + Send + Sync> = backing;
    let shared = Library::from_metallib_shared(Arc::clone(&shared_owner)).expect("shared parses");
    drop(shared_owner);

    assert_eq!(shared, owned);
    assert_eq!(shared.content_hash(), owned.content_hash());
    assert_eq!(shared.bytes().as_ptr(), backing_ptr, "thin shared library must be zero-copy");
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    let func = shared.function("kernel_0007").expect("function lookup");
    drop(shared);
    assert_eq!(drops.load(Ordering::SeqCst), 0, "Function keeps backing alive after Library drops");
    drop(func);
    assert_eq!(drops.load(Ordering::SeqCst), 1, "Backing releases once last Function drops");

    // 2. Universal Mach-O metallib: zero-copy sub-slice inside backing buffer
    let wrapped = universal(UniversalHeader::MachO, &[(AIR_SLICE, &raw)]);
    let drops_u = Arc::new(AtomicUsize::new(0));
    let backing_u = Arc::new(TrackedBytes {
        data: wrapped,
        drops: Arc::clone(&drops_u),
    });
    let u_start = backing_u.data.as_ptr() as usize;
    let u_end = u_start + backing_u.data.len();
    let shared_u = Library::from_metallib_shared(backing_u).expect("universal shared parses");
    assert_eq!(shared_u, owned);
    let slice_ptr = shared_u.bytes().as_ptr() as usize;
    assert!(
        slice_ptr >= u_start && slice_ptr + shared_u.bytes().len() <= u_end,
        "universal shared library must view sub-slice without copying"
    );
    drop(shared_u);
    assert_eq!(drops_u.load(Ordering::SeqCst), 1);

    // 3. Corrupted metallib error path still drops backing cleanly
    let mut bad = raw;
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let drops_err = Arc::new(AtomicUsize::new(0));
    let backing_err = Arc::new(TrackedBytes {
        data: bad,
        drops: Arc::clone(&drops_err),
    });
    assert!(Library::from_metallib_shared(backing_err).is_err());
    assert_eq!(drops_err.load(Ordering::SeqCst), 1);
}
"""
    if "shared_metallib_is_zero_copy_equal_and_releases_after_last_function" in src:
        return src
    return src + addition


def patch_native_metal_library_rs(src: str) -> str:
    src = replace_once(
        src,
        """    pub fn from_metallib(bytes: &[u8]) -> Result<Self, Error> {
        AirLibrary::from_metallib(bytes).map(Self)
    }

    pub fn function_names(&self) -> Vec<String> {
        self.0
            .functions()
            .map(|function| function.name.to_owned())
            .collect()
    }""",
        """    pub fn from_metallib(bytes: &[u8]) -> Result<Self, Error> {
        AirLibrary::from_metallib(bytes).map(Self)
    }

    pub fn from_air_shared(bytes: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Result<Self, Error> {
        AirLibrary::from_air_shared(bytes).map(Self)
    }

    pub fn from_metallib_shared(bytes: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Result<Self, Error> {
        AirLibrary::from_metallib_shared(bytes).map(Self)
    }

    pub fn function_count(&self) -> u32 {
        self.0.len()
    }

    pub fn function_name(&self, index: u32) -> Option<&str> {
        self.0.functions().nth(index as usize).map(|f| f.name)
    }

    pub fn function_names(&self) -> Vec<String> {
        self.0
            .functions()
            .map(|function| function.name.to_owned())
            .collect()
    }""",
        "NativeMetalLibrary.rs shared constructors + indexed name lookup",
    )

    test_add = """
    #[test]
    fn external_library_ffi_releases_on_error_and_after_last_function() {
        use std::ffi::c_void;
        use std::sync::atomic::{AtomicUsize, Ordering};

        unsafe extern "C" fn count_release(ctx: *mut c_void) {
            if !ctx.is_null() {
                let counter = unsafe { &*(ctx as *const AtomicUsize) };
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }

        // Error path (null device): release callback MUST still run exactly once.
        let drops_err = AtomicUsize::new(0);
        let null_lib = unsafe {
            crate::objects::nmb_library_new_external(
                std::ptr::null_mut(),
                b"MTLB".as_ptr() as *const c_void,
                4,
                false,
                (&drops_err as *const AtomicUsize) as *mut c_void,
                Some(count_release),
            )
        };
        assert!(null_lib.is_null());
        assert_eq!(drops_err.load(Ordering::SeqCst), 1, "null-device failure must invoke release_fn once");

        // Shared AIR zero-copy test through Library::from_air_shared + function_count/function_name
        let mut air_len: usize = 0;
        let air_ptr = unsafe { crate::objects::nmb_fixture_air(&mut air_len) };
        let air = unsafe { std::slice::from_raw_parts(air_ptr as *const u8, air_len) }.to_vec();
        struct TrackedAir(Vec<u8>, Arc<AtomicUsize>);
        impl AsRef<[u8]> for TrackedAir {
            fn as_ref(&self) -> &[u8] { &self.0 }
        }
        impl Drop for TrackedAir {
            fn drop(&mut self) { self.1.fetch_add(1, Ordering::SeqCst); }
        }
        let drops_ok = Arc::new(AtomicUsize::new(0));
        let owner: Arc<dyn AsRef<[u8]> + Send + Sync> = Arc::new(TrackedAir(air, Arc::clone(&drops_ok)));
        let lib = Library::from_air_shared(owner).expect("shared air parses");
        assert!(lib.function_count() >= 1);
        let first_name = lib.function_name(0).expect("index 0 name").to_owned();
        let func = lib.new_function_with_name(&first_name).expect("function lookup");
        drop(lib);
        assert_eq!(drops_ok.load(Ordering::SeqCst), 0, "Function must retain external backing");
        drop(func);
        assert_eq!(drops_ok.load(Ordering::SeqCst), 1, "External backing must drop after last Function");
    }
}"""
    src = replace_once(
        src,
        """        let spec = lib
            .new_function_with_name_constant_values(&name, &FunctionConstantValues::defaults())
            .expect("specialized function");
        assert!(spec.function_constants_dictionary().expect("specialized constants").is_empty());
    }
}""",
        """        let spec = lib
            .new_function_with_name_constant_values(&name, &FunctionConstantValues::defaults())
            .expect("specialized function");
        assert!(spec.function_constants_dictionary().expect("specialized constants").is_empty());
    }""" + test_add,
        "NativeMetalLibrary.rs external FFI unit test",
    )
    return src


def patch_native_metal_objects_h(src: str) -> str:
    return replace_once(
        src,
        "/* A metallib (a universal one gives its AIR64 slice), or with air set bare AIR bitcode. */\n"
        "NmbLibrary *nmb_library_new(NmbDevice *, const void *bytes, size_t length, bool air);\n",
        "/* A metallib (a universal one gives its AIR64 slice), or with air set bare AIR bitcode. */\n"
        "NmbLibrary *nmb_library_new(NmbDevice *, const void *bytes, size_t length, bool air);\n"
        "/* Zero-copy library over externally owned immutable bytes (e.g. read-only mmap / dispatch_data_t).\n"
        " * Ownership of (release_ctx, release_fn) transfers unconditionally: release_fn(release_ctx) is\n"
        " * always invoked even on error/null return, or after the last Library/Function reference drops. */\n"
        "typedef void (*NmbReleaseCallback)(void *ctx);\n"
        "NmbLibrary *nmb_library_new_external(NmbDevice *, const void *bytes, size_t length, bool air,\n"
        "                                     void *release_ctx, NmbReleaseCallback release_fn);\n",
        "NativeMetalObjects.h nmb_library_new_external",
    )


def patch_native_metal_objects_rs(src: str) -> str:
    src = replace_once(
        src,
        """pub struct NmbLibrary(Library, Vec<String>, Device);
pub struct NmbFunction(Function, Device);

/// # Safety
/// `bytes` holds `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmb_library_new(device: *mut NmbDevice, bytes: *const c_void, length: usize, air: bool) -> *mut NmbLibrary {
    guard(std::ptr::null_mut(), || {
        let device = get(device)?.0.clone();
        if bytes.is_null() || length == 0 {
            return Err("no library bytes".into());
        }
        // SAFETY: the caller's contract.
        let bytes = unsafe { std::slice::from_raw_parts(bytes as *const u8, length) };
        let library = if air {
            Library::from_air(bytes).map_err(e("AIR"))?
        } else {
            Library::from_metallib(crate::air_slice(bytes).ok_or("metallib without an AIR64 slice")?).map_err(e("metallib"))?
        };
        let names = library.function_names();
        Ok(boxed(NmbLibrary(library, names, device)))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_library_release(library: *mut NmbLibrary) {
    release(library)
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_library_function_count(library: *const NmbLibrary) -> u32 {
    guard(0, || Ok(get(library)?.1.len() as u32))
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_library_function_name(library: *const NmbLibrary, index: u32, out: *mut c_char, size: usize) -> usize {
    guard(0, || {
        let names = &get(library)?.1;
        Ok(copy_out(names.get(index as usize).ok_or("function index")?, out, size))
    })
}

/// # Safety
/// `name` is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmb_function_new(library: *mut NmbLibrary, name: *const c_char) -> *mut NmbFunction {
    guard(std::ptr::null_mut(), || {
        if name.is_null() {
            return Err("null function name".into());
        }
        // SAFETY: the caller's contract.
        let name = unsafe { CStr::from_ptr(name) }.to_str().map_err(e("function name"))?;
        let library = get(library)?;
        let function = library.0.new_function_with_name(name).map_err(e("function"))?;
        Ok(boxed(NmbFunction(function, library.2.clone())))
    })
}""",
        """pub struct NmbLibrary(Library, Device);
pub struct NmbFunction(Function, Device);

pub type NmbReleaseCallback = unsafe extern "C" fn(*mut c_void);

struct ExternalLibraryBytes {
    ptr: *const u8,
    len: usize,
    release_ctx: *mut c_void,
    release_fn: Option<NmbReleaseCallback>,
}

// SAFETY: The caller guarantees immutable bytes for the full lifetime until `release_fn(release_ctx)`,
// and that `release_fn` is thread-safe (e.g. ObjC ARC release / POSIX munmap).
unsafe impl Send for ExternalLibraryBytes {}
unsafe impl Sync for ExternalLibraryBytes {}

impl AsRef<[u8]> for ExternalLibraryBytes {
    fn as_ref(&self) -> &[u8] {
        if self.len == 0 || self.ptr.is_null() {
            &[]
        } else {
            // SAFETY: Validated non-null immutable slice alive until Drop invokes release_fn.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
}

impl Drop for ExternalLibraryBytes {
    fn drop(&mut self) {
        if let Some(release_fn) = self.release_fn.take() {
            // SAFETY: Ownership of release_ctx was transferred into ExternalLibraryBytes.
            unsafe { release_fn(self.release_ctx) };
        }
    }
}

/// # Safety
/// `bytes` holds `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmb_library_new(device: *mut NmbDevice, bytes: *const c_void, length: usize, air: bool) -> *mut NmbLibrary {
    guard(std::ptr::null_mut(), || {
        let device = get(device)?.0.clone();
        if bytes.is_null() || length == 0 {
            return Err("no library bytes".into());
        }
        // SAFETY: the caller's contract.
        let bytes = unsafe { std::slice::from_raw_parts(bytes as *const u8, length) };
        let library = if air {
            Library::from_air(bytes).map_err(e("AIR"))?
        } else {
            Library::from_metallib(crate::air_slice(bytes).ok_or("metallib without an AIR64 slice")?).map_err(e("metallib"))?
        };
        Ok(boxed(NmbLibrary(library, device)))
    })
}

/// Zero-copy library backed by caller-owned immutable bytes (e.g. read-only `mmap` or retained
/// `dispatch_data_t`). Ownership of `(release_ctx, release_fn)` transfers unconditionally so
/// `release_fn(release_ctx)` always runs even on error or panic.
///
/// # Safety
/// `bytes` holds `length` immutable bytes valid until `release_fn(release_ctx)` runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmb_library_new_external(
    device: *mut NmbDevice,
    bytes: *const c_void,
    length: usize,
    air: bool,
    release_ctx: *mut c_void,
    release_fn: Option<NmbReleaseCallback>,
) -> *mut NmbLibrary {
    let backing = Arc::new(ExternalLibraryBytes {
        ptr: bytes as *const u8,
        len: length,
        release_ctx,
        release_fn,
    });
    guard(std::ptr::null_mut(), move || {
        let device = get(device)?.0.clone();
        if bytes.is_null() || length == 0 {
            return Err("no library bytes".into());
        }
        let shared: Arc<dyn AsRef<[u8]> + Send + Sync> = backing;
        let library = if air {
            Library::from_air_shared(shared).map_err(e("AIR"))?
        } else {
            let slice = shared.as_ref().as_ref();
            crate::air_slice(slice).ok_or("metallib without an AIR64 slice")?;
            Library::from_metallib_shared(shared).map_err(e("metallib"))?
        };
        Ok(boxed(NmbLibrary(library, device)))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_library_release(library: *mut NmbLibrary) {
    release(library)
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_library_function_count(library: *const NmbLibrary) -> u32 {
    guard(0, || Ok(get(library)?.0.function_count()))
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_library_function_name(library: *const NmbLibrary, index: u32, out: *mut c_char, size: usize) -> usize {
    guard(0, || {
        let lib = &get(library)?.0;
        Ok(copy_out(lib.function_name(index).ok_or("function index")?, out, size))
    })
}

/// # Safety
/// `name` is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmb_function_new(library: *mut NmbLibrary, name: *const c_char) -> *mut NmbFunction {
    guard(std::ptr::null_mut(), || {
        if name.is_null() {
            return Err("null function name".into());
        }
        // SAFETY: the caller's contract.
        let name = unsafe { CStr::from_ptr(name) }.to_str().map_err(e("function name"))?;
        let library = get(library)?;
        let function = library.0.new_function_with_name(name).map_err(e("function"))?;
        Ok(boxed(NmbFunction(function, library.1.clone())))
    })
}""",
        "NativeMetalObjects.rs NmbLibrary + nmb_library_new_external",
    )

    src = replace_once(
        src,
        "        let function = library.0.new_function_with_name_constant_values(name, &values).map_err(e(\"specialized function\"))?;\n"
        "        Ok(boxed(NmbFunction(function, library.2.clone())))\n",
        "        let function = library.0.new_function_with_name_constant_values(name, &values).map_err(e(\"specialized function\"))?;\n"
        "        Ok(boxed(NmbFunction(function, library.1.clone())))\n",
        "NativeMetalObjects.rs specialized library.1",
    )

    src = replace_once(
        src,
        "        let NmbLibrary(library, _, device) = get(library)?;\n",
        "        let NmbLibrary(library, device) = get(library)?;\n",
        "NativeMetalObjects.rs specialize_prime_function destructure",
    )
    return src


def patch_frontend_mm(src: str) -> str:
    src = replace_once(
        src,
        """- (id<MTLLibrary>)newLibraryWithData:(dispatch_data_t)data error:(NSError **)error {
 const void *bytes=nullptr;size_t size=0;dispatch_data_t mapped=dispatch_data_create_map(data,&bytes,&size);
 size_t sliceOff=0,sliceSize=0;
 const void *sliceBytes=bytes;size_t sliceLen=size;
 if(extractEmbeddedMtlbSlice(bytes,size,&sliceOff,&sliceSize)) {
  sliceBytes=static_cast<const uint8_t *>(bytes)+sliceOff;sliceLen=sliceSize;
 }
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,sliceBytes,sliceLen,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=mapped;libraryAirBytes(library,sliceBytes,sliceLen);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}""",
        """- (id<MTLLibrary>)newLibraryWithData:(dispatch_data_t)data error:(NSError **)error {
 const void *bytes=nullptr;size_t size=0;dispatch_data_t mapped=dispatch_data_create_map(data,&bytes,&size);
 size_t sliceOff=0,sliceSize=0;
 const void *sliceBytes=bytes;size_t sliceLen=size;
 if(extractEmbeddedMtlbSlice(bytes,size,&sliceOff,&sliceSize)) {
  sliceBytes=static_cast<const uint8_t *>(bytes)+sliceOff;sliceLen=sliceSize;
 }
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nullptr;
 if(mapped && sliceBytes && sliceLen) {
  void *retained=(__bridge_retained void *)mapped;
  handle=nmb_library_new_external(gDevice,sliceBytes,sliceLen,false,retained,nbReleaseObjcObject);
 } else {
  handle=nmb_library_new(gDevice,sliceBytes,sliceLen,false);
 }
 gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=mapped;libraryAirBytes(library,sliceBytes,sliceLen);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}""",
        "NativeBridgeMetalFrontend.mm newLibraryWithData zero-copy",
    )

    # Add NBMmappedStorage + helpers at file scope right before @interface NBLibrary
    src = replace_once(
        src,
        "// ---- libraries, functions, states ----\n@interface NBLibrary : NBObject",
        """// ---- libraries, functions, states ----
@interface NBMmappedStorage : NSObject
@property(nonatomic,readonly) const void *bytes;
@property(nonatomic,readonly) size_t length;
- (instancetype)initWithMapBase:(void *)base length:(size_t)len;
- (void)adviseDontNeed;
@end

@implementation NBMmappedStorage {
 void *_mapBase;
 size_t _mapLen;
}
- (instancetype)initWithMapBase:(void *)base length:(size_t)len {
 if((self=[super init])) {
  _mapBase=base;
  _mapLen=len;
 }
 return self;
}
- (const void *)bytes { return _mapBase; }
- (size_t)length { return _mapLen; }
- (void)adviseDontNeed {
 if(_mapBase && _mapLen >= (1u << 20)) {
  madvise(_mapBase,_mapLen,MADV_RANDOM);
  madvise(_mapBase,_mapLen,MADV_DONTNEED);
 }
}
- (void)dealloc {
 if(_mapBase && _mapLen) {
  munmap(_mapBase,_mapLen);
  _mapBase=nullptr;
  _mapLen=0;
 }
}
@end

static void nbReleaseObjcObject(void *ctx) {
 if(ctx) {
  id obj=(__bridge_transfer id)ctx;
  (void)obj;
 }
}

// G62/W68: Direct read-only file mmap for regular metallib files >= 64 KiB so /private/var (HFS+)
// shader chunks stay clean file-backed VM pages (0 B MALLOC_LARGE / phys_footprint) instead of
// falling back to Foundation NSDataReadingMappedIfSafe -> read() into anonymous heap.
static NBMmappedStorage *nbMapRegularFileReadOnly(NSString *path) {
 const char *cpath=path.fileSystemRepresentation;
 if(!cpath || !cpath[0])return nil;
 const int fd=open(cpath,O_RDONLY);
 if(fd<0)return nil;
 struct stat st={};
 if(fstat(fd,&st)!=0 || !S_ISREG(st.st_mode) || st.st_size<=0) {
  close(fd);
  return nil;
 }
 const uint64_t fsize64=static_cast<uint64_t>(st.st_size);
 if(fsize64 < (64u << 10) || fsize64 > static_cast<uint64_t>(SIZE_MAX)) {
  close(fd);
  return nil;
 }
 const size_t fsize=static_cast<size_t>(fsize64);
 void *base=mmap(nullptr,fsize,PROT_READ,MAP_PRIVATE,fd,0);
 close(fd);
 if(base==MAP_FAILED)return nil;
 if(fsize >= (1u << 20)) {
  madvise(base,fsize,MADV_SEQUENTIAL);
 }
 return [[NBMmappedStorage alloc] initWithMapBase:base length:fsize];
}

@interface NBLibrary : NBObject""",
        "NativeBridgeMetalFrontend.mm NBMmappedStorage + nbMapRegularFileReadOnly",
    )

    src = replace_once(
        src,
        """ if((magic[0]==0xca&&magic[1]==0xfe&&magic[2]==0xba&&magic[3]==0xbe)||
    (magic[0]==0xcf&&magic[1]==0xfa&&magic[2]==0xed&&magic[3]==0xfe)) {
  NSData *mapped=[NSData dataWithContentsOfFile:p options:NSDataReadingMappedIfSafe error:nil];
  size_t sliceOff=0,sliceSize=0;
  return mapped && extractEmbeddedMtlbSlice(mapped.bytes,mapped.length,&sliceOff,&sliceSize);
 }""",
        """ if((magic[0]==0xca&&magic[1]==0xfe&&magic[2]==0xba&&magic[3]==0xbe)||
    (magic[0]==0xcf&&magic[1]==0xfa&&magic[2]==0xed&&magic[3]==0xfe)) {
  size_t sliceOff=0,sliceSize=0;
  if(NBMmappedStorage *ms=nbMapRegularFileReadOnly(p)) {
   const bool ok=extractEmbeddedMtlbSlice(ms.bytes,ms.length,&sliceOff,&sliceSize);
   [ms adviseDontNeed];
   return ok;
  }
  NSData *mapped=[NSData dataWithContentsOfFile:p options:NSDataReadingMappedIfSafe error:nil];
  return mapped && extractEmbeddedMtlbSlice(mapped.bytes,mapped.length,&sliceOff,&sliceSize);
 }""",
        "NativeBridgeMetalFrontend.mm fileHasMtlbMagic mmap",
    )

    src = replace_once(
        src,
        """- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {
 NSString *resolved=resolveCachedMetallibPath(path);
 NSString *target=resolved?resolved:path;
 NSData *bytes=target?[NSData dataWithContentsOfFile:target options:NSDataReadingMappedIfSafe error:error]:nil;
 if(!bytes){if(target)reportUnreadableLibrary(target);return nil;}
 size_t sliceOff=0,sliceSize=0;
 const void *sliceBytes=bytes.bytes;size_t sliceLen=bytes.length;
 if(extractEmbeddedMtlbSlice(bytes.bytes,bytes.length,&sliceOff,&sliceSize)) {
  sliceBytes=static_cast<const uint8_t *>(bytes.bytes)+sliceOff;sliceLen=sliceSize;
 }
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,sliceBytes,sliceLen,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=bytes;libraryAirBytes(library,sliceBytes,sliceLen);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}""",
        """- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {
 NSString *resolved=resolveCachedMetallibPath(path);
 NSString *target=resolved?resolved:path;
 if(!target)return nil;
 NBMmappedStorage *mappedStorage=nbMapRegularFileReadOnly(target);
 id backingStorage=mappedStorage;
 const void *rawBytes=mappedStorage?mappedStorage.bytes:nullptr;
 size_t rawLen=mappedStorage?mappedStorage.length:0;
 if(!backingStorage) {
  NSData *bytes=[NSData dataWithContentsOfFile:target options:NSDataReadingMappedIfSafe error:error];
  if(!bytes){reportUnreadableLibrary(target);return nil;}
  backingStorage=bytes;
  rawBytes=bytes.bytes;
  rawLen=bytes.length;
 }
 size_t sliceOff=0,sliceSize=0;
 const void *sliceBytes=rawBytes;size_t sliceLen=rawLen;
 if(extractEmbeddedMtlbSlice(rawBytes,rawLen,&sliceOff,&sliceSize)) {
  sliceBytes=static_cast<const uint8_t *>(rawBytes)+sliceOff;sliceLen=sliceSize;
 }
 const uint64_t libraryBegan=nowUs();
 void *retained=(__bridge_retained void *)backingStorage;
 NmbLibrary *handle=nmb_library_new_external(gDevice,sliceBytes,sliceLen,false,retained,nbReleaseObjcObject);
 gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 if(mappedStorage)[mappedStorage adviseDontNeed];
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=backingStorage;libraryAirBytes(library,sliceBytes,sliceLen);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}""",
        "NativeBridgeMetalFrontend.mm newLibraryWithFile zero-copy mmap",
    )
    return src


def patch_host_stub(src: str, label: str) -> str:
    if "nmb_library_new_external" in src:
        return src
    if "NmbLibrary *nmb_library_new(NmbDevice *, const void *bytes, size_t length, bool air) { return nullptr; }\n" in src:
        return replace_once(
            src,
            "NmbLibrary *nmb_library_new(NmbDevice *, const void *bytes, size_t length, bool air) { return nullptr; }\n",
            "NmbLibrary *nmb_library_new(NmbDevice *, const void *bytes, size_t length, bool air) { return nullptr; }\n"
            "NmbLibrary *nmb_library_new_external(NmbDevice *, const void *, size_t, bool, void *ctx, NmbReleaseCallback fn) { if (fn) fn(ctx); return nullptr; }\n",
            label,
        )
    return replace_once(
        src,
        "NmbLibrary *nmb_library_new(NmbDevice *, const void *, size_t, bool) { return nullptr; }\n",
        "NmbLibrary *nmb_library_new(NmbDevice *, const void *, size_t, bool) { return nullptr; }\n"
        "NmbLibrary *nmb_library_new_external(NmbDevice *, const void *, size_t, bool, void *ctx, NmbReleaseCallback fn) { if (fn) fn(ctx); return nullptr; }\n",
        label,
    )


def patch_plugin_mm(src: str) -> str:
    src = replace_once(src, EXPECTED_G60_COMP, COMPONENT_ID, "plugin component ID")
    src = replace_once(src, "G60-v86", "G60-v86+G62-w68", "plugin log tag G62-w68")
    src = replace_once(
        src,
        '        "/Frameworks/UnityFramework.framework",\n'
        '        "/Frameworks/libUE4.dylib",\n'
        '        "/Frameworks/Unreal.framework",\n',
        '        "/Frameworks/UnityFramework.framework",\n'
        '        "/Frameworks/libUE4.dylib",\n'
        '        "/Frameworks/Unreal.framework",\n'
        '        "/Frameworks/UnrealEngine.framework",\n',
        "plugin UnrealEngine.framework HeavyGame detection",
    )
    return src


def patch_air_llvm_rs(src: str) -> str:
    return replace_once(
        src,
        """            LlvmIntrinsic::Agx(op) => return op.signature(),
        })
    }

    /// Read the call's immediates into the variant.""",
        """            LlvmIntrinsic::Agx(op) => return op.signature(),
        })
    }

    /// The signature of the declaration an older LLVM wrote for a memory intrinsic, which has an
    /// `i32` alignment before the volatile flag; `None` for any other operation.
    pub(super) fn legacy_signature(&self) -> Option<Signature> {
        let sig = self.signature()?;
        let (ret, params) = (sig.ret, sig.params());
        match self {
            LlvmIntrinsic::Memset { .. }
            | LlvmIntrinsic::Memcpy { .. }
            | LlvmIntrinsic::Memmove { .. } => {
                let (head, flag) = params.split_at(params.len().checked_sub(1)?);
                let mut legacy = head.to_vec();
                legacy.push(Operand::Imm(ImmKind::I32));
                legacy.extend_from_slice(flag);
                Some(Signature::new(ret, &legacy))
            }
            _ => None,
        }
    }

    /// Read the call's immediates into the variant.""",
        "metal2vulkan-air llvm.rs legacy_signature",
    )


def patch_air_intrinsics_mod_rs(src: str) -> str:
    src = replace_once(
        src,
        """            Ok(llvm::Parsed::Kept(op)) => match op.signature() {
                Some(sig) if !sig.matches(types, fn_ty) => DeclClass::Mismatch,
                _ => DeclClass::Llvm(op),
            },""",
        """            Ok(llvm::Parsed::Kept(op)) => match op.signature() {
                Some(sig)
                    if !sig.matches(types, fn_ty)
                        && !op
                            .legacy_signature()
                            .is_some_and(|legacy| legacy.matches(types, fn_ty)) =>
                {
                    DeclClass::Mismatch
                }
                _ => DeclClass::Llvm(op),
            },""",
        "metal2vulkan-air intrinsics/mod.rs classify legacy_signature",
    )

    addition = """
/// What upgrading a legacy memory intrinsic's call removed: the alignment it stated, and the
/// operand position it held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LegacyAlignment {
    /// The alignment; `None` for an alignment of 0, which states none.
    pub align: Option<crate::ir::Align>,
    /// The position of the removed operand (3), whose attributes go with it.
    pub removed: usize,
    /// The pointer operands it applies to: the destination, and the source of a copy.
    pub pointers: usize,
}

/// Why a legacy memory intrinsic's call is not upgraded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LegacyAlignmentError {
    /// The alignment is not a constant ([`IntrinsicError::ImmediateNotConstant`]).
    Intrinsic(IntrinsicError),
    /// The alignment is a constant that is not a power of two, or is above 2^32: a malformed
    /// record, as an `align` attribute of that value is.
    Malformed,
}

/// Upgrade a call of a memory intrinsic declared with an `i32` alignment before the volatile flag
/// (`llvm.memcpy.p0i8.p0i8.i64(i8*, i8*, i64, i32, i1)`) to the current form, as LLVM's reader
/// upgrades it (`UpgradeIntrinsicCall`).
pub(crate) fn upgrade_legacy_memory(
    class: DeclClass,
    args: &mut Vec<Value>,
    consts: &ConstTable,
) -> Result<Option<LegacyAlignment>, LegacyAlignmentError> {
    let DeclClass::Llvm(op) = class else {
        return Ok(None);
    };
    let Some(legacy) = op
        .legacy_signature()
        .filter(|legacy| legacy.params().len() == args.len())
    else {
        return Ok(None);
    };
    let removed = args.len().saturating_sub(2);
    let bytes = Immediates::new(legacy, args, consts)
        .get(removed)
        .map_err(LegacyAlignmentError::Intrinsic)?;
    let align = match bytes {
        0 => None,
        bytes => Some(crate::ir::Align::from_bytes(bytes).ok_or(LegacyAlignmentError::Malformed)?),
    };
    args.remove(removed);
    let pointers = match op {
        LlvmIntrinsic::Memset { .. } => 1,
        _ => 2,
    };
    Ok(Some(LegacyAlignment {
        align,
        removed,
        pointers,
    }))
}
"""
    if "pub(crate) fn upgrade_legacy_memory" not in src:
        src = src + addition
    return src


def patch_air_bitcode_function_rs(src: str) -> str:
    src = replace_once(
        src,
        "use crate::intrinsics::{self, Bound, DeclClass};\n",
        "use crate::intrinsics::{self, Bound, DeclClass, LegacyAlignmentError};\n",
        "bitcode/function.rs import LegacyAlignmentError",
    )
    src = replace_once(
        src,
        "    InstKind, IntFlags, IntPredicate, LoopHints, Md, MdId, Ordering, RangeMd, Sym, Symbols,\n",
        "    InstKind, IntFlags, IntPredicate, LoopHints, Md, MdId, Ordering, ParamAttrs, RangeMd, Sym,\n    Symbols,\n",
        "bitcode/function.rs import ParamAttrs",
    )
    src = replace_once(
        src,
        "        let mut enums = SiteEnums::default();\n        let attrs = match list {",
        "        let mut enums = SiteEnums::default();\n        let mut attrs = match list {",
        "bitcode/function.rs mut attrs",
    )
    src = replace_once(
        src,
        """                Some(Box::new(CallAttrs {
                    func: resolved.func,
                    ret: resolved.ret,
                    params: resolved.params.into_boxed_slice(),
                }))
            }
        };
        let callee = match target {""",
        """                Some(Box::new(CallAttrs {
                    func: resolved.func,
                    ret: resolved.ret,
                    params: resolved.params.into_boxed_slice(),
                }))
            }
        };
        if let Target::Intrinsic(_, class) = &target {
            // An older LLVM's memory intrinsic takes its alignment as an operand; the current
            // form states it as the pointers' `align` attribute, which lowering reads. A constant
            // alignment that is not a power of two is a malformed record, as an `align`
            // attribute of that value is.
            let upgraded = intrinsics::upgrade_legacy_memory(*class, &mut args, cx.consts)
                .map_err(|e| match e {
                    LegacyAlignmentError::Intrinsic(e) => {
                        Error::from(InputError::new(InputErrorKind::Intrinsic(e), s.location()))
                    }
                    LegacyAlignmentError::Malformed => bad(),
                })?;
            if let Some(legacy) = upgraded {
                attrs = upgrade_legacy_attrs(attrs, &mut enums, legacy, m)?;
            }
        }
        let callee = match target {""",
        "bitcode/function.rs call upgrade_legacy_memory",
    )
    src = replace_once(
        src,
        "/// What a call's callee operand names, before its arguments are read.\nenum Target {",
        """/// `attrs` and `enums` of a legacy memory intrinsic's call, upgraded as LLVM's reader does: the
/// removed alignment operand's attributes go with it, the later positions move down, and the
/// leading pointer operands' `align` is the alignment the operand stated (replacing their own,
/// none for an alignment of 0).
pub(super) fn upgrade_legacy_attrs(
    attrs: Option<Box<CallAttrs>>,
    enums: &mut SiteEnums,
    legacy: intrinsics::LegacyAlignment,
    m: &mut Meter,
) -> Result<Option<Box<CallAttrs>>, Error> {
    if enums.params.len() > legacy.removed {
        enums.params.remove(legacy.removed);
    }
    let CallAttrs { func, ret, params } = match attrs {
        Some(a) => *a,
        None if legacy.align.is_none() => return Ok(None),
        None => {
            m.charge(std::mem::size_of::<CallAttrs>())?;
            CallAttrs::default()
        }
    };
    let mut params = params.into_vec();
    if params.len() > legacy.removed {
        params.remove(legacy.removed);
    }
    if legacy.align.is_some() {
        let missing = legacy.pointers.saturating_sub(params.len());
        m.reserve(&mut params, missing)?;
        params.resize(params.len().max(legacy.pointers), ParamAttrs::default());
    }
    for p in params.iter_mut().take(legacy.pointers) {
        p.align = legacy.align;
    }
    Ok(Some(Box::new(CallAttrs {
        func,
        ret,
        params: params.into_boxed_slice(),
    })))
}

/// What a call's callee operand names, before its arguments are read.
enum Target {""",
        "bitcode/function.rs upgrade_legacy_attrs helper",
    )
    return src


def patch_air_verify_rs(src: str) -> str:
    src = replace_once(
        src,
        "use crate::graph::{Cfg, DomTree};\n",
        "use crate::graph::{Cfg, DomTree};\nuse crate::intrinsics::{LlvmIntrinsic, Template};\n",
        "ir/verify.rs import LlvmIntrinsic, Template",
    )
    src = replace_once(
        src,
        """                let Some((ret, params, vararg)) = fn_sig(types, fn_ty) else {
                    return operand(false);
                };
                let arity_ok = if vararg {""",
        """                let Some((ret, params, vararg)) = fn_sig(types, fn_ty) else {
                    return operand(false);
                };
                // A memory intrinsic declared with an alignment operand (an older LLVM's form,
                // its `i32` alignment before the `i1` volatile flag) is called without it: decode
                // moved its value to the pointers' `align`. So is one whose volatile flag is not
                // yet a constant (`Callee::Unbound`), which specialization binds as it binds the
                // current form's.
                let upgraded: Vec<TypeId>;
                let legacy = |params: &[TypeId]| match params {
                    [.., align, flag] if params.len() == 5 => {
                        self.ty(*align) == Some(&Type::Int(32)) && self.is_i1(*flag)
                    }
                    _ => false,
                };
                let params = match call.callee {
                    Callee::Llvm {
                        op:
                            LlvmIntrinsic::Memset { .. }
                            | LlvmIntrinsic::Memcpy { .. }
                            | LlvmIntrinsic::Memmove { .. },
                        ..
                    }
                    | Callee::Unbound {
                        template:
                            Template::Llvm(
                                LlvmIntrinsic::Memset { .. }
                                | LlvmIntrinsic::Memcpy { .. }
                                | LlvmIntrinsic::Memmove { .. },
                            ),
                        ..
                    } if !vararg && call.args.len() + 1 == params.len() && legacy(params) => {
                        upgraded = params
                            .iter()
                            .enumerate()
                            .filter(|&(i, _)| i + 2 != params.len())
                            .map(|(_, &p)| p)
                            .collect();
                        &upgraded[..]
                    }
                    _ => params,
                };
                let arity_ok = if vararg {""",
        "ir/verify.rs legacy 5-param memory intrinsic arity",
    )
    return src


def patch_air_intrinsics_tests_rs(src: str) -> str:
    addition = """
#[test]
fn legacy_five_operand_memory_intrinsics_classify_and_upgrade() {
    use crate::ir::{Align, ArgIdx};

    let mut types = TypeTable::new();
    let m = &mut meter();
    let void = types.intern(Type::Void, m).unwrap();
    let p0 = types.intern(Type::Ptr { space: AddrSpace::Thread }, m).unwrap();
    let p1 = types.intern(Type::Ptr { space: AddrSpace::Device }, m).unwrap();
    let i8t = types.intern(Type::Int(8), m).unwrap();
    let i32t = types.intern(Type::Int(32), m).unwrap();
    let i64t = types.intern(Type::Int(64), m).unwrap();
    let i1t = types.intern(Type::Int(1), m).unwrap();

    let mut syms = crate::ir::Symbols::new();
    let s_memset = syms.intern(b"llvm.memset.p0i8.i64", m).unwrap();
    let s_memcpy = syms.intern(b"llvm.memcpy.p0i8.p1i8.i64", m).unwrap();

    // Legacy 5-arg llvm.memset.p0i8.i64(ptr, i8, i64, i32 align, i1 volatile)
    let memset_ty = types
        .intern(
            Type::Function {
                ret: void,
                params: [p0, i8t, i64t, i32t, i1t].into(),
                vararg: false,
            },
            m,
        )
        .unwrap();
    let cls = classify(b"llvm.memset.p0i8.i64", s_memset, memset_ty, &types).expect("classified");
    assert!(matches!(
        cls,
        DeclClass::Llvm(LlvmIntrinsic::Memset {
            dst: AddrSpace::Thread,
            ..
        })
    ));

    let mut consts = ConstTable::new();
    let c_align4 = consts.intern(Constant { ty: i32t, value: Const::Int(4) }, m).unwrap();
    let c_align0 = consts.intern(Constant { ty: i32t, value: Const::Int(0) }, m).unwrap();
    let c_align3 = consts.intern(Constant { ty: i32t, value: Const::Int(3) }, m).unwrap();
    let c_false = consts.intern(Constant { ty: i1t, value: Const::Int(0) }, m).unwrap();
    let c_val = consts.intern(Constant { ty: i8t, value: Const::Int(0) }, m).unwrap();
    let c_len = consts.intern(Constant { ty: i64t, value: Const::Int(64) }, m).unwrap();
    let dst = Value::Arg(ArgIdx::new(0));

    let mut args = vec![
        dst,
        Value::Const(c_val),
        Value::Const(c_len),
        Value::Const(c_align4),
        Value::Const(c_false),
    ];
    let up = upgrade_legacy_memory(cls, &mut args, &consts)
        .expect("align=4 ok")
        .expect("upgraded");
    assert_eq!(up.align, Align::from_bytes(4));
    assert_eq!(up.removed, 3);
    assert_eq!(up.pointers, 1);
    assert_eq!(args.len(), 4);

    let mut args0 = vec![
        dst,
        Value::Const(c_val),
        Value::Const(c_len),
        Value::Const(c_align0),
        Value::Const(c_false),
    ];
    let up0 = upgrade_legacy_memory(cls, &mut args0, &consts)
        .expect("align=0 ok")
        .expect("upgraded");
    assert_eq!(up0.align, None);
    assert_eq!(args0.len(), 4);

    let mut args_bad = vec![
        dst,
        Value::Const(c_val),
        Value::Const(c_len),
        Value::Const(c_align3),
        Value::Const(c_false),
    ];
    assert_eq!(
        upgrade_legacy_memory(cls, &mut args_bad, &consts),
        Err(LegacyAlignmentError::Malformed)
    );

    // Legacy 5-arg llvm.memcpy.p0i8.p1i8.i64(ptr, ptr, i64, i32 align, i1 volatile)
    let memcpy_ty = types
        .intern(
            Type::Function {
                ret: void,
                params: [p0, p1, i64t, i32t, i1t].into(),
                vararg: false,
            },
            m,
        )
        .unwrap();
    let cls_cp = classify(b"llvm.memcpy.p0i8.p1i8.i64", s_memcpy, memcpy_ty, &types)
        .expect("classified");
    let mut args_cp = vec![
        dst,
        Value::Arg(ArgIdx::new(1)),
        Value::Const(c_len),
        Value::Const(c_align4),
        Value::Const(c_false),
    ];
    let up_cp = upgrade_legacy_memory(cls_cp, &mut args_cp, &consts)
        .expect("memcpy ok")
        .expect("upgraded");
    assert_eq!(up_cp.pointers, 2);
    assert_eq!(args_cp.len(), 4);
}
"""
    if "legacy_five_operand_memory_intrinsics_classify_and_upgrade" in src:
        return src
    return src + addition


def compute_runtime_id() -> str:
    h = hashlib.sha256()
    inputs = (
        sorted((AM_DIR / "bridge").glob("*.rs"))
        + [
            AM_DIR / "shaders/rotate_surface.ll",
            M2V_DIR / "crates/metal2vulkan-air/src/abi/keys.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/abi/args.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/llvm.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/mod.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/bitcode/function.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/ir/verify.rs",
            M2V_DIR / "crates/metal2vulkan/src/library/function.rs",
        ]
    )
    for p in inputs:
        h.update(p.name.encode("utf-8"))
        h.update(p.read_bytes())
    return "g62-" + h.hexdigest()[:12]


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
    assert "RedwoodMetal_gpu60" in preserved, "Missing RedwoodMetal_gpu60!"

    all_diffs: list[str] = []
    patches = [
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/llvm.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/llvm.rs", patch_air_llvm_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/mod.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/mod.rs", patch_air_intrinsics_mod_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/bitcode/function.rs", "metal2vulkan/crates/metal2vulkan-air/src/bitcode/function.rs", patch_air_bitcode_function_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/ir/verify.rs", "metal2vulkan/crates/metal2vulkan-air/src/ir/verify.rs", patch_air_verify_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/tests.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs", patch_air_intrinsics_tests_rs),
        (M2V_DIR / "crates/metal2vulkan/src/library/function.rs", "metal2vulkan/crates/metal2vulkan/src/library/function.rs", patch_function_rs),
        (M2V_DIR / "crates/metal2vulkan/tests/api_signatures.tsv", "metal2vulkan/crates/metal2vulkan/tests/api_signatures.tsv", patch_api_signatures_tsv),
        (M2V_DIR / "crates/metal2vulkan/src/tests/library_hash_beside.rs", "metal2vulkan/crates/metal2vulkan/src/tests/library_hash_beside.rs", patch_library_hash_beside_rs),
        (AM_DIR / "bridge/NativeMetalLibrary.rs", "AdrenoMetal/bridge/NativeMetalLibrary.rs", patch_native_metal_library_rs),
        (AM_DIR / "bridge/NativeMetalObjects.h", "AdrenoMetal/bridge/NativeMetalObjects.h", patch_native_metal_objects_h),
        (AM_DIR / "bridge/NativeMetalObjects.rs", "AdrenoMetal/bridge/NativeMetalObjects.rs", patch_native_metal_objects_rs),
        (AM_DIR / "NativeBridgeMetalFrontend.mm", "AdrenoMetal/NativeBridgeMetalFrontend.mm", patch_frontend_mm),
        (AM_DIR / "bridge/m48_wave1_host.mm", "AdrenoMetal/bridge/m48_wave1_host.mm", lambda s: patch_host_stub(s, "m48_wave1_host.mm")),
        (AM_DIR / "bridge/surface_use_cmdbuf_host.mm", "AdrenoMetal/bridge/surface_use_cmdbuf_host.mm", lambda s: patch_host_stub(s, "surface_use_cmdbuf_host.mm")),
        (AM_DIR / "bridge/dawn_metal_selectors_host.mm", "AdrenoMetal/bridge/dawn_metal_selectors_host.mm", lambda s: patch_host_stub(s, "dawn_metal_selectors_host.mm")),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm),
    ]
    for path, key, fn in patches:
        old = snapshot_or_restore(path, key)
        new = fn(old)
        if not path.exists() or path.read_text(encoding="utf-8") != new:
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
        print("=== [TEST 1/3] metal2vulkan library zero-copy + hash_beside unit tests ===", flush=True)
        run(
            [
                CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan",
                "--lib", "library_hash_beside",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )
        print("=== [TEST 2/3] metal2vulkan-air ABI + intrinsics + bitcode + verify tests ===", flush=True)
        for mod_filter in ("abi::tests", "intrinsics::tests", "bitcode::", "ir::verify_tests"):
            run(
                [
                    CARGO, "test", "-j4", "--offline",
                    "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                    "-p", "metal2vulkan-air",
                    "--lib", mod_filter,
                    "--target-dir", str(HOST_TARGET_DIR),
                ],
                env=env_host,
                timeout=300,
            )
        print("=== [TEST 3/3] AdrenoMetal bridge unit tests (incl. nmb_library_new_external) ===", flush=True)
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
    primelist_path = BP_DIR / "nx789j_ios26_g62.primelist"
    shutil.copy2(PRIMELIST_G60, primelist_path)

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
    for m in [b"G62-w68", b"NBMmappedStorage", b"UnrealEngine.framework", b"air.thread_execution_width"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu62"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"Runtime ID = {rid}", flush=True)
    print(f"SHA256 RedwoodMetal_gpu62 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU62_W68_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
