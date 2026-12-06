#!/usr/bin/env python3
"""v58 R3.1b + Espresso URL (r3) builder for RedwoodMetal_gpu20r3 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of merged `RedwoodMetal_gpu20r2` (`e17d937`, preserving exact gpu17/gpu19/gpu20r2
`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold gpu-prime, ZERO new boot-args,
and ZERO Rust bridge changes):

  - #907 Espresso / Vision / CoreML GPU URL Fix (`AdrenoMetal/NativeBridgeMetalFrontend.mm`):
      * Apple Metal's `newLibraryWithURL:error:` (and sibling URL entry points) accepts schemeless
        absolute-path `NSURL`s created with `[NSURL URLWithString:@"/System/.../default.metallib"]`
        (used by `Espresso.framework` for Vision/CoreML GPU inference).
      * Adds unified helper `normalizeMetalFileURL(NSURL *url)` used by ALL 3 `isFileURL` entry points
        (`-[NBDeviceMethods newLibraryWithURL:error:]`, `-[NBDeviceMethods newBinaryArchiveWithDescriptor:error:]`,
        and `-[NBBinaryArchive serializeToURL:error:]`):
          - If `url.isFileURL` -> return `url` unchanged.
          - If `!url.scheme.length && !url.host.length && url.path.length && [url.path hasPrefix:@"/"]` ->
            return `[NSURL fileURLWithPath:url.path]`.
          - Strictly rejects `nil`, empty paths, relative paths (`foo/bar`), non-file schemes (`http://`,
            `https://`, `data:`), and protocol-relative network URLs (`//host/path`) with
            `"a file URL is required"`.
  - Keeps ALL proven `gpu20r2` (#902 fix) invariants intact:
      * Exact canonical-path allowlist ONLY for `<sysroot>/System/Library/Frameworks/ImageIO.framework/archive.metallib`
        with Mach-O 64 / Universal FAT magic (NEVER `MTLB` / `QuartzCore` / `RenderBox`).
      * Lazy `Registry` registration in `NativeMetalArchive.rs` (zero Rust diff vs `gpu20r2`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu20r2 or Turnip *_gpu1..gpu15).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g20r3-v58"
PRE_DIR = ROOT / ".g18_metal_pre"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu20r3"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu20r3.a"
PRIMELIST_SRC = WORK_ROOT / "build-plugin-g14/nx789j_ios26.primelist"
IMPELLER_CHECK_DIR = ROOT / "impeller_metallib_check/checker"
WAVEA_CHECK_DIR = ROOT / "wavea_check"

PATCH_G20R3_AM_OUT = OUT_DIR / "g20r3-v58-adrenometal-sys-archive.patch"
PATCH_G20R3_PLUGIN_OUT = OUT_DIR / "g20r3-v58-plugin.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"
LAVAPIPE_ICD = Path("/usr/share/vulkan/icd.d/lvp_icd.json")
LLVM24_AS_SHIM = WORK_ROOT / "llvm24-as"

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-nx789j-g20r3-v58-r31b"
EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"

ALL_SNAP_TARGETS = [
    ("m2v", "crates/metal2vulkan-runtime/src/command.rs"),
    ("m2v", "crates/metal2vulkan-runtime/src/render.rs"),
    ("m2v", "crates/metal2vulkan-runtime/src/render_encoder.rs"),
    ("m2v", "crates/metal2vulkan-runtime/src/tests/command.rs"),
    ("m2v", "crates/metal2vulkan-runtime/src/tests/indirect.rs"),
    ("m2v", "crates/metal2vulkan-runtime/src/tests/mod.rs"),
    ("am", "bridge/NativeMetalArchive.rs"),
    ("am", "NativeBridgeMetalFrontend.mm"),
    ("plugin", "g1-RedwoodMetalPlugin.mm"),
]


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, capture: bool = False) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=capture, text=True, check=True)
    return res.stdout if capture else ""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def replace_once(text: str, old: str, new: str, label: str) -> str:
    c = text.count(old)
    assert c == 1, f"{label}: expected 1 match, got {c}"
    return text.replace(old, new, 1)


def target_path(group: str, rel: str) -> Path:
    if group == "m2v":
        return M2V_DIR / rel
    if group == "am":
        return AM_DIR / rel
    if group == "plugin":
        return WORK_ROOT / rel
    raise ValueError(group)


def write_if_changed(dst: Path, text: str) -> None:
    if dst.exists() and dst.read_text(encoding="utf-8") == text:
        return
    dst.write_text(text, encoding="utf-8", newline="\n")


def restore_gpu17_snapshots() -> None:
    assert PRE_DIR.is_dir(), f"Missing frozen gpu17 snapshot dir: {PRE_DIR}"
    for group, rel in ALL_SNAP_TARGETS:
        snap = PRE_DIR / f"{group}__{rel.replace('/', '__')}"
        assert snap.is_file(), f"Missing snapshot: {snap}"
        if (group, rel) in (
            ("am", "bridge/NativeMetalArchive.rs"),
            ("am", "NativeBridgeMetalFrontend.mm"),
            ("plugin", "g1-RedwoodMetalPlugin.mm"),
        ):
            continue
        dst = target_path(group, rel)
        write_if_changed(dst, snap.read_text(encoding="utf-8"))
    ro_dst = M2V_DIR / "crates/metal2vulkan-runtime/src/tests/render_offsets.rs"
    if ro_dst.exists():
        ro_dst.unlink()
    print("Restored all 6 m2v files -> exact frozen gpu17 baseline (preserving NMB_RUNTIME_ID)", flush=True)


def patch_native_metal_archive_rs(text: str) -> str:
    # Identical to gpu20r2 (ZERO Rust bridge diff vs gpu20r2!)
    text = replace_once(
        text,
        """struct Files {
    members: BTreeSet<(u8, Hash256)>,
    files: BTreeMap<String, Vec<u8>>,
    bytes: usize,
}""",
        """struct Files {
    members: BTreeSet<(u8, Hash256)>,
    files: BTreeMap<String, Vec<u8>>,
    bytes: usize,
    registered: bool,
}""",
        "NativeMetalArchive.rs Files.registered",
    )

    text = replace_once(
        text,
        """    warmed: Mutex<BTreeSet<(u8, Hash256)>>,
    system: Option<Arc<crate::system_cache::SystemLayer>>,
}""",
        """    warmed: Mutex<BTreeSet<(u8, Hash256)>>,
    system: Option<Arc<crate::system_cache::SystemLayer>>,
    publish_pending: Arc<std::sync::atomic::AtomicBool>,
    publish_wake: Arc<(Mutex<(u64, bool)>, std::sync::Condvar)>,
}

fn publish_next_backoff_ms(cur_ms: u64, did_work: bool) -> u64 {
    if did_work {
        return 500;
    }
    match cur_ms {
        0..=999 => 1000,
        1000..=1999 => 2000,
        2000..=3999 => 4000,
        4000..=7999 => 8000,
        8000..=14999 => 15000,
        _ => 30000,
    }
}""",
        "NativeMetalArchive.rs Registry fields & backoff helper",
    )

    text = replace_once(
        text,
        """            indices: [crate::ownership::IndexPool::new(rt::IndexClass::Texture), crate::ownership::IndexPool::new(rt::IndexClass::Sampler)],
            system: crate::system_cache::system_layer(),
        });
        if registry.shared_writer {
            let weak = Arc::downgrade(&registry);
            // Only a system-cache writer publishes. Ordinary applications create no worker.
            // G14/v27 (P0-1): run at QOS_CLASS_BACKGROUND with O(1) incremental file tracking
            // and adaptive 500ms/1000ms sleep so cache publication never saturates CPU.
            let _ = std::thread::Builder::new().name("nmb-cache-publish".into()).spawn(move || {
                #[cfg(any(target_os = "ios", target_os = "macos"))]
                {
                    unsafe extern "C" {
                        fn pthread_set_qos_class_self_np(qos_class: libc::c_uint, relative_priority: libc::c_int) -> libc::c_int;
                    }
                    unsafe { let _ = pthread_set_qos_class_self_np(0x09 /* QOS_CLASS_BACKGROUND */, 0); }
                }
                let mut seen = BTreeMap::new();
                let mut published_files = BTreeSet::new();
                loop {
                    let Some(registry) = weak.upgrade() else { break; };
                    let did_work = registry.publish_changed(&mut seen, &mut published_files);
                    drop(registry);
                    std::thread::sleep(std::time::Duration::from_millis(if did_work { 500 } else { 1000 }));
                }
            });
        }""",
        """            indices: [crate::ownership::IndexPool::new(rt::IndexClass::Texture), crate::ownership::IndexPool::new(rt::IndexClass::Sampler)],
            system: crate::system_cache::system_layer(),
            publish_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            publish_wake: Arc::new((Mutex::new((0u64, false)), std::sync::Condvar::new())),
        });
        if registry.shared_writer {
            let weak = Arc::downgrade(&registry);
            let pending = Arc::clone(&registry.publish_pending);
            let wake = Arc::clone(&registry.publish_wake);
            // Only a system-cache writer publishes. Ordinary applications create no worker.
            // G19/v36r2 (M18-1r2): QOS_CLASS_BACKGROUND + O(1) prev_dirs skip + exponential idle
            // backoff (500ms -> 30s) + lock-free AtomicBool arm + mandatory 500ms post-wake
            // coalescing debounce (eliminates #845 0ms-debounce read_dir storm during gpu-prime).
            let _ = std::thread::Builder::new().name("nmb-cache-publish".into()).spawn(move || {
                #[cfg(any(target_os = "ios", target_os = "macos"))]
                {
                    unsafe extern "C" {
                        fn pthread_set_qos_class_self_np(qos_class: libc::c_uint, relative_priority: libc::c_int) -> libc::c_int;
                    }
                    unsafe { let _ = pthread_set_qos_class_self_np(0x09 /* QOS_CLASS_BACKGROUND */, 0); }
                }
                let mut seen = BTreeMap::new();
                let mut published_files = BTreeSet::new();
                let mut prev_dirs = Vec::new();
                let mut delay_ms = 500u64;
                let mut last_gen = 0u64;
                loop {
                    let Some(registry) = weak.upgrade() else { break; };
                    pending.store(false, std::sync::atomic::Ordering::Release);
                    let did_work = registry.publish_changed(&mut seen, &mut published_files, &mut prev_dirs);
                    drop(registry);
                    delay_ms = publish_next_backoff_ms(delay_ms, did_work);
                    let (ref lock, ref cvar) = *wake;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.1 {
                        break;
                    }
                    if guard.0 != last_gen {
                        last_gen = guard.0;
                        delay_ms = 500;
                        drop(guard);
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        continue;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(guard, std::time::Duration::from_millis(delay_ms))
                        .unwrap_or_else(|e| e.into_inner());
                    if guard.1 {
                        break;
                    }
                    if guard.0 != last_gen {
                        last_gen = guard.0;
                        delay_ms = 500;
                        drop(guard);
                        // Mandatory 500ms coalescing debounce after activity wake (prevents 0ms wake storm).
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                }
            });
        }""",
        "NativeMetalArchive.rs worker loop",
    )

    text = replace_once(
        text,
        """    pub fn prepare_compute(&self, device: &rt::Device, descriptor: &ComputePipelineDescriptor) {
        if self.system.is_none() && self.archives.lock().unwrap_or_else(|e| e.into_inner()).is_empty() { return; }
        if !self.first_lookup(0, *device.translator().compute_pipeline_key(descriptor).digest()) { return; }""",
        """    fn note_cache_activity(&self) {
        if !self.shared_writer || self.publish_pending.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let (ref lock, ref cvar) = *self.publish_wake;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.wrapping_add(1);
        cvar.notify_one();
    }
    pub fn prepare_compute(&self, device: &rt::Device, descriptor: &ComputePipelineDescriptor) {
        if self.system.is_none() && self.archives.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            self.note_cache_activity();
            return;
        }
        if !self.first_lookup(0, *device.translator().compute_pipeline_key(descriptor).digest()) { return; }
        self.note_cache_activity();""",
        "NativeMetalArchive.rs prepare_compute",
    )

    text = replace_once(
        text,
        """    pub fn prepare_render(&self, device: &rt::Device, descriptor: &RenderPipelineDescriptor) {
        if self.system.is_none() && self.archives.lock().unwrap_or_else(|e| e.into_inner()).is_empty() { return; }
        if !self.first_lookup(1, *device.translator().queried_render_descriptor_key(descriptor).digest()) { return; }""",
        """    pub fn prepare_render(&self, device: &rt::Device, descriptor: &RenderPipelineDescriptor) {
        if self.system.is_none() && self.archives.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            self.note_cache_activity();
            return;
        }
        if !self.first_lookup(1, *device.translator().queried_render_descriptor_key(descriptor).digest()) { return; }
        self.note_cache_activity();""",
        "NativeMetalArchive.rs prepare_render",
    )

    text = replace_once(
        text,
        """    fn publish_changed(
        &self,
        seen: &mut BTreeMap<PathBuf, std::time::SystemTime>,
        published_files: &mut BTreeSet<PathBuf>,
    ) -> bool {
        let mut directories = vec![self.cache_root.clone()];
        for entry in std::fs::read_dir(&self.cache_root).into_iter().flatten().flatten() {
            let name=entry.file_name(); let Some(name)=name.to_str() else { continue; };
            if name.strip_prefix('g').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                directories.push(entry.path());
                directories.push(entry.path().join("translations"));
                directories.push(entry.path().join("renders"));
            }
        }
        seen.retain(|path, _| directories.contains(path));
        published_files.retain(|path| path.parent().is_some_and(|dir| directories.iter().any(|d| d == dir)));""",
        """    fn publish_changed(
        &self,
        seen: &mut BTreeMap<PathBuf, std::time::SystemTime>,
        published_files: &mut BTreeSet<PathBuf>,
        prev_dirs: &mut Vec<PathBuf>,
    ) -> bool {
        let mut directories = vec![self.cache_root.clone()];
        for entry in std::fs::read_dir(&self.cache_root).into_iter().flatten().flatten() {
            let name=entry.file_name(); let Some(name)=name.to_str() else { continue; };
            if name.strip_prefix('g').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                directories.push(entry.path());
                directories.push(entry.path().join("translations"));
                directories.push(entry.path().join("renders"));
            }
        }
        directories.sort();
        if directories != *prev_dirs {
            seen.retain(|path, _| directories.contains(path));
            published_files.retain(|path| path.parent().is_some_and(|dir| directories.iter().any(|d| d == dir)));
            *prev_dirs = directories.clone();
        }""",
        "NativeMetalArchive.rs publish_changed",
    )

    text = replace_once(
        text,
        """#[derive(Clone)]
pub struct BinaryArchive {
    device: rt::Device,
    files: Arc<Mutex<Files>>,
}
impl BinaryArchive {
    pub fn new(
        device: &rt::Device,
        registry: &Registry,
        path: Option<&Path>,
    ) -> Result<Self, String> {""",
        """#[derive(Clone)]
pub struct BinaryArchive {
    device: rt::Device,
    files: Arc<Mutex<Files>>,
    registry: Weak<Registry>,
}
impl BinaryArchive {
    pub fn new(
        device: &rt::Device,
        registry: &Arc<Registry>,
        path: Option<&Path>,
    ) -> Result<Self, String> {""",
        "NativeMetalArchive.rs BinaryArchive struct & new sig",
    )

    text = replace_once(
        text,
        """        let files = Arc::new(Mutex::new(files));
        registry.add(&files);
        Ok(Self {
            device: device.clone(),
            files,
        })""",
        """        let mut files = files;
        let should_register = !files.files.is_empty();
        if should_register {
            files.registered = true;
        }
        let files = Arc::new(Mutex::new(files));
        if should_register {
            registry.add(&files);
        }
        Ok(Self {
            device: device.clone(),
            files,
            registry: Arc::downgrade(registry),
        })""",
        "NativeMetalArchive.rs BinaryArchive::new lazy register",
    )

    text = replace_once(
        text,
        """        for (name, bytes) in additions.files {
            files.insert(name, bytes)?;
        }
        files.members.insert((kind, key));
        Ok(())
    }""",
        """        let need_register = {
            for (name, bytes) in additions.files {
                files.insert(name, bytes)?;
            }
            files.members.insert((kind, key));
            let need = !files.registered && !files.files.is_empty();
            if need {
                files.registered = true;
            }
            need
        };
        drop(files);
        if need_register {
            if let Some(reg) = self.registry.upgrade() {
                reg.add(&self.files);
            }
        }
        Ok(())
    }""",
        "NativeMetalArchive.rs BinaryArchive::merge lazy register outside lock",
    )

    text = replace_once(
        text,
        """impl Drop for Registry {
    fn drop(&mut self) {
        if self.shared_writer {
            self.publish_changed(&mut BTreeMap::new(), &mut BTreeSet::new());
        }
    }
}""",
        """impl Drop for Registry {
    fn drop(&mut self) {
        let (ref lock, ref cvar) = *self.publish_wake;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.1 = true;
            cvar.notify_all();
        }
        if self.shared_writer {
            self.publish_changed(&mut BTreeMap::new(), &mut BTreeSet::new(), &mut Vec::new());
        }
    }
}""",
        "NativeMetalArchive.rs Registry::drop",
    )

    text = replace_once(
        text,
        """            indices: [
                crate::ownership::IndexPool::new(rt::IndexClass::Texture),
                crate::ownership::IndexPool::new(rt::IndexClass::Sampler),
            ],
            system: None,
        };
        let mut seen = BTreeMap::new();
        let mut pub_set = BTreeSet::new();
        assert!(reg.publish_changed(&mut seen, &mut pub_set));
        assert_eq!(std::fs::metadata(&f1).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(pub_set.contains(&f1));
        // Second run with no dir change does zero work.
        assert!(!reg.publish_changed(&mut seen, &mut pub_set));
        // Even if we mutate f1's mode back and add f2, f1 is tracked as already published (O(1) skip) while f2 is published.
        std::fs::set_permissions(&f1, std::fs::Permissions::from_mode(0o600)).unwrap();
        let f2 = g1_tr.join("bbb");
        std::fs::write(&f2, b"two").unwrap();
        std::fs::set_permissions(&f2, std::fs::Permissions::from_mode(0o600)).unwrap();
        seen.clear();
        assert!(reg.publish_changed(&mut seen, &mut pub_set));
        assert_eq!(std::fs::metadata(&f1).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&f2).unwrap().permissions().mode() & 0o777, 0o644);
        // Retiring g1 prunes both entries from pub_set.
        std::fs::remove_dir_all(root.join("g1")).unwrap();
        assert!(!reg.publish_changed(&mut seen, &mut pub_set));
        assert!(pub_set.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}""",
        """            indices: [
                crate::ownership::IndexPool::new(rt::IndexClass::Texture),
                crate::ownership::IndexPool::new(rt::IndexClass::Sampler),
            ],
            system: None,
            publish_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            publish_wake: Arc::new((Mutex::new((0u64, false)), std::sync::Condvar::new())),
        };
        let mut seen = BTreeMap::new();
        let mut pub_set = BTreeSet::new();
        let mut prev_dirs = Vec::new();
        assert!(reg.publish_changed(&mut seen, &mut pub_set, &mut prev_dirs));
        assert_eq!(std::fs::metadata(&f1).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(pub_set.contains(&f1));
        assert!(!prev_dirs.is_empty());
        // Second run with no dir change does zero work.
        assert!(!reg.publish_changed(&mut seen, &mut pub_set, &mut prev_dirs));
        // Even if we mutate f1's mode back and add f2, f1 is tracked as already published (O(1) skip) while f2 is published.
        std::fs::set_permissions(&f1, std::fs::Permissions::from_mode(0o600)).unwrap();
        let f2 = g1_tr.join("bbb");
        std::fs::write(&f2, b"two").unwrap();
        std::fs::set_permissions(&f2, std::fs::Permissions::from_mode(0o600)).unwrap();
        seen.clear();
        assert!(reg.publish_changed(&mut seen, &mut pub_set, &mut prev_dirs));
        assert_eq!(std::fs::metadata(&f1).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&f2).unwrap().permissions().mode() & 0o777, 0o644);
        // Retiring g1 prunes both entries from pub_set.
        std::fs::remove_dir_all(root.join("g1")).unwrap();
        assert!(!reg.publish_changed(&mut seen, &mut pub_set, &mut prev_dirs));
        assert!(pub_set.is_empty());
        // Lock-free coalescing: 1000 rapid activity notes bump generation exactly once until cleared.
        for _ in 0..1000 {
            reg.note_cache_activity();
        }
        assert_eq!(reg.publish_wake.0.lock().unwrap().0, 1);
        reg.publish_pending.store(false, std::sync::atomic::Ordering::Release);
        reg.note_cache_activity();
        assert_eq!(reg.publish_wake.0.lock().unwrap().0, 2);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn publish_backoff_progression_and_reset() {
        let mut delay = 500u64;
        for expected in [1000, 2000, 4000, 8000, 15000, 30000, 30000] {
            delay = publish_next_backoff_ms(delay, false);
            assert_eq!(delay, expected);
        }
        assert_eq!(publish_next_backoff_ms(delay, true), 500);
    }
    #[test]
    #[ignore = "requires a Vulkan ICD such as Mesa lavapipe (VK_ICD_FILENAMES=.../lvp_icd.json)"]
    fn e2e_lavapipe_empty_binary_archive_lazy_reg_fail_on_miss_and_serialize() {
        use std::ffi::CString;
        let root = std::env::temp_dir().join(format!("nmb-g20r2-arch-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let loader = CString::new("/usr/lib/x86_64-linux-gnu/libvulkan.so.1").unwrap();
        let cache_c = CString::new(cache.to_str().unwrap()).unwrap();
        let (dev, reg) = crate::open(&loader, &cache_c).expect("open lavapipe device");

        // 1. Empty archive (same path as ImageIO system foreign archive fallback) stays unregistered
        //    so `!has_sources` fast path incurs zero descriptor hashing overhead.
        let empty = BinaryArchive::new(&dev, &reg, None).expect("empty BinaryArchive");
        assert!(reg.archives.lock().unwrap().is_empty(), "empty archive must not pollute Registry.archives");

        // 2. Build a real compute pipeline descriptor from the embedded runtime_examples AIR fixture.
        let mut air_len: usize = 0;
        let air_ptr = unsafe { crate::objects::nmb_fixture_air(&mut air_len) };
        assert!(!air_ptr.is_null() && air_len > 0);
        let air_slice = unsafe { std::slice::from_raw_parts(air_ptr as *const u8, air_len) };
        let lib = crate::library::Library::from_air(air_slice).expect("parse fixture air");
        let func = lib.new_function_with_name("scale_and_offset").expect("find scale_and_offset");
        let desc = ComputePipelineDescriptor::new(StageSource::Function(func.function_descriptor()));

        // 3. Strict MTLPipelineOptionFailOnBinaryArchiveMiss (contains_compute == false) MUST miss;
        //    normal fallback compilation (no FailOnBinaryArchiveMiss) MUST succeed.
        assert!(!empty.contains_compute(&dev, &desc), "empty archive must strictly miss on FailOnBinaryArchiveMiss");
        let _fallback_pso = crate::pipelines::compute(&dev, &desc).expect("fallback compute pipeline compile");

        // 4. Populating the archive lazily registers it in Registry (zero lock nesting) and flips hit=true.
        empty.add_compute_pipeline_functions(&desc).expect("add compute pipeline to empty archive");
        assert_eq!(reg.archives.lock().unwrap().len(), 1, "populated archive must register lazily once");
        assert!(empty.contains_compute(&dev, &desc), "populated archive must hit");

        // 5. Serialize to writable path -> valid NMBAR002 round-trip; serialize to missing dir -> clean Err.
        let out_file = root.join("saved.nmbar");
        empty.serialize_to_url(&out_file).expect("serialize NMBAR002");
        let saved_bytes = std::fs::read(&out_file).unwrap();
        assert!(saved_bytes.starts_with(b"NMBAR002"));
        let reloaded = BinaryArchive::new(&dev, &reg, Some(&out_file)).expect("reload NMBAR002");
        assert!(reloaded.contains_compute(&dev, &desc));

        let bad_dir = root.join("no-such-ro-dir/archive.metallib");
        assert!(empty.serialize_to_url(&bad_dir).is_err(), "serialize into unwritable/missing dir must fail cleanly");

        // 6. Corrupted / third-party foreign files still strictly rejected by BinaryArchive::new(Some(path)).
        let foreign_file = root.join("third_party_macho.metallib");
        std::fs::write(&foreign_file, [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0, 1, 2, 3, 4]).unwrap();
        assert!(BinaryArchive::new(&dev, &reg, Some(&foreign_file)).is_err());

        // 7. 4-thread concurrent clone/contains/serialize/drop stress (zero deadlock / UAF / race).
        let mut joins = Vec::new();
        for tid in 0..4usize {
            let a = empty.clone();
            let d = dev.clone();
            let cdesc = desc.clone();
            let p = root.join(format!("concurrent_{tid}.nmbar"));
            joins.push(std::thread::spawn(move || {
                for _ in 0..16 {
                    assert!(a.contains_compute(&d, &cdesc));
                }
                a.serialize_to_url(&p).expect("concurrent serialize");
            }));
        }
        for j in joins {
            j.join().expect("thread join");
        }
        drop(reloaded);
        drop(empty);
        let live_refs = reg.archives.lock().unwrap().iter().filter(|w| w.strong_count() > 0).count();
        assert_eq!(live_refs, 0, "all dropped archive weak refs must have strong_count == 0");
        let _ = std::fs::remove_dir_all(&root);
    }
}""",
        "NativeMetalArchive.rs tests + G20r2/r3 Lavapipe E2E",
    )
    return text


def patch_frontend_mm(text: str) -> str:
    # Include <limits.h> for PATH_MAX
    text = replace_once(
        text,
        "#include <sys/stat.h>\n",
        "#include <sys/stat.h>\n#include <limits.h>\n",
        "NativeBridgeMetalFrontend.mm include limits.h",
    )

    # G20r2/v58 counter right next to gForeignArchives
    text = replace_once(
        text,
        "// G12/v25: archives refused by their first eight bytes (not the runtime's NMBAR002), for the TP row.\n"
        "static std::atomic<uint64_t> gForeignArchives{0};\n",
        "// G12/v25: archives refused by their first eight bytes (not the runtime's NMBAR002), for the TP row.\n"
        "static std::atomic<uint64_t> gForeignArchives{0};\n"
        "// G20r2/v58 (R3.1b): verified allowlisted Apple system foreign archives opened as empty NBBinaryArchive.\n"
        "static std::atomic<uint64_t> gEmptySystemArchives{0};\n",
        "NativeBridgeMetalFrontend.mm gEmptySystemArchives",
    )

    # G19/v36r2 (M18-2)
    old_m18 = """#if (defined(__IPHONE_OS_VERSION_MIN_REQUIRED) && __IPHONE_OS_VERSION_MIN_REQUIRED >= 270000) || \\
    (TARGET_OS_OSX && defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && __MAC_OS_X_VERSION_MIN_REQUIRED >= 270000)
static constexpr bool kSurfaceFlush=false;
#else
static constexpr bool kSurfaceFlush=true;
#endif
// Diagnostic: while /private/var/ngpu/debug/no-surface-flush exists when the process starts, no surface is flushed here either.
static const bool gSkipSurfaceFlush=access("/private/var/ngpu/debug/no-surface-flush",F_OK)==0;
static uint64_t flushSurfaces(NSMutableSet *surfaces) {
 if(!kSurfaceFlush || !surfaces.count || gSkipSurfaceFlush)return 0;"""
    new_m18 = """// G19/v36r2 (M18-2): Disassembly of iOS 26.6.2 (23G90) libsystem_platform.dylib confirms
// _sys_dcache_flush is literally `dsb ish; ret` (zero dc civac), so scanning/sorting/flushing
// _surfaces twice per CB wastes CPU. Reversible via boot-arg gpu-surface-flush=1.
#if (defined(__IPHONE_OS_VERSION_MIN_REQUIRED) && __IPHONE_OS_VERSION_MIN_REQUIRED >= 260000) || \\
    (TARGET_OS_OSX && defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && __MAC_OS_X_VERSION_MIN_REQUIRED >= 270000)
static constexpr bool kSurfaceFlush=false;
#else
static constexpr bool kSurfaceFlush=true;
#endif
static bool surfaceFlushEnabled() {
 static const bool on=[]{
  if(access("/private/var/ngpu/debug/no-surface-flush",F_OK)==0)return false;
  const char *e=getenv("NATIVE_METAL_SURFACE_FLUSH");
  if(e && e[0]=='1' && e[1]=='\\0')return true;
  if(e && e[0]=='0' && e[1]=='\\0')return false;
  return kSurfaceFlush;
 }();
 return on;
}
static uint64_t flushSurfaces(NSMutableSet *surfaces) {
 if(!surfaceFlushEnabled() || !surfaces.count)return 0;"""
    text = replace_once(text, old_m18, new_m18, "NativeBridgeMetalFrontend.mm M18-2")

    # G20r3/v58 (#907): Shared Metal file-URL normalizer + serializeToURL:error:
    old_ser = """@implementation NBBinaryArchive
- (void)dealloc {DetailSpan timing(20,(uintptr_t)_handle);nmb_binary_archive_release(_handle);}
- (NSUInteger)options {return 0;}
- (BOOL)addRenderPipelineFunctionsWithDescriptor:(MTLRenderPipelineDescriptor *)d error:(NSError **)error {
 auto *p=new NBRenderDescriptor();
 const bool ok=renderDescriptor(d,p,error) && nmb_binary_archive_add_render(_handle,p);delete p;
 if(!ok)return failWith<BOOL>(error,@"archive render pipeline",NO);
 if(error)*error=nil;return YES;
}
- (BOOL)addComputePipelineFunctionsWithDescriptor:(MTLComputePipelineDescriptor *)d error:(NSError **)error {
 NmbComputePipelineDescriptor p={};std::vector<NmbFunction *> linked,privateLinked;
 if(!computeDescriptor(d,&p,linked,privateLinked,error))return NO;
 if(!nmb_binary_archive_add_compute_descriptor(_handle,&p))return failWith<BOOL>(error,@"archive compute pipeline",NO);
 if(error)*error=nil;return YES;
}
- (BOOL)serializeToURL:(NSURL *)url error:(NSError **)error {
 if(!url.isFileURL){if(error)*error=nbError(@"a file URL is required");return NO;}
 if(!nmb_binary_archive_serialize(_handle,url.fileSystemRepresentation))return failWith<BOOL>(error,@"archive serialize",NO);
 if(error)*error=nil;return YES;
}
@end"""
    new_ser = """// G20r3/v58 (#907): Apple Metal accepts schemeless absolute-path NSURLs created with
// [NSURL URLWithString:@"/System/.../default.metallib"] (e.g. Espresso.framework / Vision / CoreML).
// Normalize only nil-scheme, nil-host absolute paths to file URLs; strictly reject non-file schemes
// (http://, data:, etc.), protocol-relative URLs (//host/path), relative paths, and empty/nil URLs.
static NSURL *normalizeMetalFileURL(NSURL *url) {
 if(!url)return nil;
 if(url.isFileURL)return url;
 if(url.scheme.length || url.host.length)return nil;
 NSString *path=url.path;
 if(!path.length || ![path hasPrefix:@"/"])return nil;
 return [NSURL fileURLWithPath:path];
}
@implementation NBBinaryArchive
- (void)dealloc {DetailSpan timing(20,(uintptr_t)_handle);nmb_binary_archive_release(_handle);}
- (NSUInteger)options {return 0;}
- (BOOL)addRenderPipelineFunctionsWithDescriptor:(MTLRenderPipelineDescriptor *)d error:(NSError **)error {
 auto *p=new NBRenderDescriptor();
 const bool ok=renderDescriptor(d,p,error) && nmb_binary_archive_add_render(_handle,p);delete p;
 if(!ok)return failWith<BOOL>(error,@"archive render pipeline",NO);
 if(error)*error=nil;return YES;
}
- (BOOL)addComputePipelineFunctionsWithDescriptor:(MTLComputePipelineDescriptor *)d error:(NSError **)error {
 NmbComputePipelineDescriptor p={};std::vector<NmbFunction *> linked,privateLinked;
 if(!computeDescriptor(d,&p,linked,privateLinked,error))return NO;
 if(!nmb_binary_archive_add_compute_descriptor(_handle,&p))return failWith<BOOL>(error,@"archive compute pipeline",NO);
 if(error)*error=nil;return YES;
}
- (BOOL)serializeToURL:(NSURL *)url error:(NSError **)error {
 NSURL *fileURL=normalizeMetalFileURL(url);
 if(!fileURL){if(error)*error=nbError(@"a file URL is required");return NO;}
 if(!nmb_binary_archive_serialize(_handle,fileURL.fileSystemRepresentation))return failWith<BOOL>(error,@"archive serialize",NO);
 if(error)*error=nil;return YES;
}
@end"""
    text = replace_once(text, old_ser, new_ser, "NativeBridgeMetalFrontend.mm G20r3 normalizeMetalFileURL + serializeToURL")

    # G20r3/v58 (#907): newLibraryWithURL:error:
    old_liburl = """- (id<MTLLibrary>)newLibraryWithURL:(NSURL *)url error:(NSError **)error {
 if(!url.isFileURL){if(error)*error=nbError(@"a file URL is required");return nil;}
 return [(id<MTLDevice>)self newLibraryWithFile:url.path error:error];
}"""
    new_liburl = """- (id<MTLLibrary>)newLibraryWithURL:(NSURL *)url error:(NSError **)error {
 NSURL *fileURL=normalizeMetalFileURL(url);
 if(!fileURL){if(error)*error=nbError(@"a file URL is required");return nil;}
 return [(id<MTLDevice>)self newLibraryWithFile:fileURL.path error:error];
}"""
    text = replace_once(text, old_liburl, new_liburl, "NativeBridgeMetalFrontend.mm G20r3 newLibraryWithURL")

    # G20r2+G20r3/v58: Strictly allowlisted ImageIO.framework/archive.metallib + normalized fileURL
    old_arch = """- (id<MTLBinaryArchive>)newBinaryArchiveWithDescriptor:(MTLBinaryArchiveDescriptor *)d error:(NSError **)error {
 if(d.url && !d.url.isFileURL){if(error)*error=nbError(@"a file URL is required");return nil;}
 // G12/v25: an archive the runtime did not write (Apple's GPU binary archives a framework names: AGX code, never NMBAR002) is
 // refused by its first eight bytes instead of being read whole and SHA-256 hashed first (NativeMetalArchive.rs: "archive checksum
 // mismatch"). The same harmless prefix; a file shorter than the magic, or one that does not open, keeps the runtime's own answer.
 if(d.url) {
  const char *archivePath=d.url.fileSystemRepresentation;
  const int fd=archivePath ? open(archivePath,O_RDONLY|O_CLOEXEC) : -1;
  if(fd>=0) {
   char magic[8]={};
   const ssize_t got=pread(fd,magic,sizeof magic,0);
   close(fd);
   if(got==(ssize_t)sizeof magic && memcmp(magic,"NMBAR002",sizeof magic)!=0) {
    gForeignArchives.fetch_add(1,std::memory_order_relaxed);
    NSString *what=@"native-metal: binary archive refused: not a native-metal archive (foreign format)";
    static std::atomic<int> toldForeign{0};
    if(toldForeign.fetch_add(1)<4)NBLOG(@"%@",what);else noteProblem(what);
    if(error)*error=nbError(what);
    return nil;
   }
  }
 }
 NmbBinaryArchive *handle=nmb_binary_archive_new(gDevice,d.url?d.url.fileSystemRepresentation:nullptr);
 if(!handle)return failWith<id<MTLBinaryArchive>>(error,@"binary archive",nil);
 NBBinaryArchive *archive=[NBBinaryArchive new];archive.handle=handle;if(error)*error=nil;return (id<MTLBinaryArchive>)archive;
}"""
    new_arch = """// G20r2/v58 (R3.1b, #902 fix): Only genuine Apple AGX Mach-O / Universal Fat binary archives
// (NEVER MTLB shader libraries like QuartzCore.framework/default.metallib!) on the exact verified
// system allowlist (`ImageIO.framework/archive.metallib`) are opened as a valid empty NBBinaryArchive.
// Disassembly of iOS 26.6.2 (23G90) proved:
//  - QuartzCore opens QuartzCore.framework/default.metallib (MTLB) via newBinaryArchiveWithDescriptor:;
//    if non-nil, QuartzCore sets [ctx+4232]|=0x400 and enqueues all 524 offline manifest pipelines
//    (0x184153b24) where any unsupported spec enters an unbounded retry loop (0x183fd31dc->0x183fd2f98),
//    killing backboardd and crash-looping SpringBoard.
//  - RenderBox already runs 100% on GPU when archive.metallib returns nil (0x196a85c28); returning an
//    empty archive only adds wasted options=4 miss passes in backboardd/SpringBoard.
//  - ImageIO -[HDRMetalContext init] (0x186439d24) is the ONLY framework that aborts to slow CPU
//    HDRImageConverter_SIMD when its bundle archive returns nil, and its lookup sites (0x18643a450,
//    0x18643a778) cleanly retry ONCE with setBinaryArchives:nil, options:0 on miss.
static bool isAppleSystemForeignArchiveMagic(const uint8_t magic[8],ssize_t got) {
 if(got!=8 || memcmp(magic,"NMBAR002",8)==0)return false;
 if(magic[0]==0xcf && magic[1]==0xfa && magic[2]==0xed && magic[3]==0xfe)return true;
 if(magic[0]==0xca && magic[1]==0xfe && magic[2]==0xba && (magic[3]==0xbe || magic[3]==0xbf))return true;
 if((magic[0]==0xbe || magic[0]==0xbf) && magic[1]==0xba && magic[2]==0xfe && magic[3]==0xca)return true;
 return false;
}
static bool isAppleSystemEmptyArchiveAllowlistedPath(const char *canonicalPath) {
 if(!canonicalPath || canonicalPath[0]!='/')return false;
 if(strstr(canonicalPath,"/..")!=nullptr)return false;
 static constexpr const char *kAllowedPaths[]={
  "/System/Library/Frameworks/ImageIO.framework/archive.metallib",
  "/System/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib",
  "/private/preboot/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib",
 };
 for(const char *allowed : kAllowedPaths) {
  if(strcmp(canonicalPath,allowed)==0)return true;
 }
 return false;
}
static bool refuseSystemForeignArchives() {
 static const bool refuse=[]{
  const char *e=getenv("NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE");
  return e && e[0]=='1' && e[1]=='\\0';
 }();
 return refuse;
}
- (id<MTLBinaryArchive>)newBinaryArchiveWithDescriptor:(MTLBinaryArchiveDescriptor *)d error:(NSError **)error {
 NSURL *fileURL=d.url ? normalizeMetalFileURL(d.url) : nil;
 if(d.url && !fileURL){if(error)*error=nbError(@"a file URL is required");return nil;}
 bool openEmptySystemArchive=false;
 if(fileURL) {
  const char *archivePath=fileURL.fileSystemRepresentation;
  const int fd=archivePath ? open(archivePath,O_RDONLY|O_CLOEXEC) : -1;
  if(fd>=0) {
   struct stat st={};
   const bool isReg=(fstat(fd,&st)==0 && S_ISREG(st.st_mode));
   uint8_t magic[8]={};
   const ssize_t got=isReg ? pread(fd,magic,sizeof magic,0) : -1;
   char resolved[PATH_MAX>1024 ? PATH_MAX : 1024]={};
   const char *canon=nullptr;
   if(isReg && got==(ssize_t)sizeof magic && memcmp(magic,"NMBAR002",sizeof magic)!=0) {
#ifdef F_GETPATH
    if(fcntl(fd,F_GETPATH,resolved)==0 && resolved[0]=='/')canon=resolved;
#endif
    if(!canon)canon=realpath(archivePath,resolved);
   }
   close(fd);
   if(isReg && got==(ssize_t)sizeof magic && memcmp(magic,"NMBAR002",sizeof magic)!=0) {
    const bool rootReadOnly=(st.st_uid==0 && (st.st_mode & 0002)==0);
    if(!refuseSystemForeignArchives() && rootReadOnly && canon &&
       isAppleSystemEmptyArchiveAllowlistedPath(canon) && isAppleSystemForeignArchiveMagic(magic,got)) {
     gEmptySystemArchives.fetch_add(1,std::memory_order_relaxed);
     static std::atomic<int> toldSysEmpty{0};
     if(toldSysEmpty.fetch_add(1)<8)NBLOG(@"native-metal: system binary archive (foreign Apple format) opened empty: %s",canon);
     openEmptySystemArchive=true;
    } else {
     gForeignArchives.fetch_add(1,std::memory_order_relaxed);
     NSString *what=@"native-metal: binary archive refused: not a native-metal archive (foreign format)";
     static std::atomic<int> toldForeign{0};
     if(toldForeign.fetch_add(1)<4)NBLOG(@"%@",what);else noteProblem(what);
     if(error)*error=nbError(what);
     return nil;
    }
   }
  }
 }
 const char *openPath=(fileURL && !openEmptySystemArchive) ? fileURL.fileSystemRepresentation : nullptr;
 NmbBinaryArchive *handle=nmb_binary_archive_new(gDevice,openPath);
 if(!handle)return failWith<id<MTLBinaryArchive>>(error,@"binary archive",nil);
 NBBinaryArchive *archive=[NBBinaryArchive new];archive.handle=handle;if(error)*error=nil;return (id<MTLBinaryArchive>)archive;
}"""
    text = replace_once(text, old_arch, new_arch, "NativeBridgeMetalFrontend.mm G20r3 archive")
    return text


def patch_plugin_mm(text: str) -> str:
    # Keeps exact G19-v36r2 env wiring (ZERO new boot-args!) + updates banner tag to +G20r3-v58.
    old_env = """    // G14/v27 (P0-2c): Async render-server presentation sync via wait_scheduled (default OFF =
    // async overlap with MiniIOMobileFramebuffer::presenter(); rollback via gpu-rs-sync=1).
    if (bootArgSet("gpu-rs-sync=1")) setenv("NATIVE_METAL_RS_SYNC_WAIT", "1", 1);
    else if (bootArgSet("gpu-rs-sync=0")) setenv("NATIVE_METAL_RS_SYNC_WAIT", "0", 1);
    else setenv("NATIVE_METAL_RS_SYNC_WAIT", "0", 0);"""
    new_env = old_env + """

    // G19/v36r2 (M18-2 + T14-1r2): iOS 26+ no-op sys_dcache_flush skip (rollback gpu-surface-flush=1)
    // + Turnip gpu15 CLOCK_MONOTONIC_RAW rollback (tu-clock-uptime=1). T14-2/T14-3 removed (#845).
    if (bootArgSet("gpu-surface-flush=1")) setenv("NATIVE_METAL_SURFACE_FLUSH", "1", 1);
    else setenv("NATIVE_METAL_SURFACE_FLUSH", "0", 0);

    if (bootArgSet("tu-clock-uptime=1")) setenv("TU_DARWIN_CLOCK_UPTIME", "1", 1);
    else setenv("TU_DARWIN_CLOCK_UPTIME", "0", 0);"""
    text = replace_once(text, old_env, new_env, "g1-RedwoodMetalPlugin.mm G19-v36r2 env")

    old_banner = """        consoleLog("redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84 G11-v24+G12-v25+G13-v26+G14-v27 + m2v 87a869f7+0001..0014+0096 (cache=%s TU_DEBUG=%s TU_AUTOTUNE=%s BLOCK_MB=%s DYN_FB=%s INLINE=%s PASS_FUSION=%s FB_INPASS=%s FB_GMEM=%s LENIENT_ATT=%s LAZY_STAGING=%s TRIM=%s IDLE_MS=%s LOW_MB=%s HOST_IMPORT=%s PRIME=%u/%us SYS_CACHE=%u PRIME_YIELD=%s RS_SYNC=%s LR_GMEM=%s)\\n","""
    new_banner = """        consoleLog("redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84 G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58 + m2v 87a869f7+0001..0014+0096 (cache=%s TU_DEBUG=%s TU_AUTOTUNE=%s BLOCK_MB=%s DYN_FB=%s INLINE=%s PASS_FUSION=%s FB_INPASS=%s FB_GMEM=%s LENIENT_ATT=%s LAZY_STAGING=%s TRIM=%s IDLE_MS=%s LOW_MB=%s HOST_IMPORT=%s PRIME=%u/%us SYS_CACHE=%u PRIME_YIELD=%s RS_SYNC=%s LR_GMEM=%s SFLUSH=%s CLKU=%s)\\n","""
    text = replace_once(text, old_banner, new_banner, "g1-RedwoodMetalPlugin.mm G20r3-v58 banner fmt")

    old_args = """                   getenv("NATIVE_METAL_RS_SYNC_WAIT") ?: "0",
                   getenv("TU_AUTOTUNE_LOCAL_READ_GMEM") ?: "1");"""
    new_args = """                   getenv("NATIVE_METAL_RS_SYNC_WAIT") ?: "0",
                   getenv("TU_AUTOTUNE_LOCAL_READ_GMEM") ?: "1",
                   getenv("NATIVE_METAL_SURFACE_FLUSH") ?: "0",
                   getenv("TU_DARWIN_CLOCK_UPTIME") ?: "0");"""
    text = replace_once(text, old_args, new_args, "g1-RedwoodMetalPlugin.mm G20r3-v58 banner args")
    return text


def apply_g20r3_v58_patches() -> None:
    restore_gpu17_snapshots()
    patchers = {
        ("am", "bridge/NativeMetalArchive.rs"): patch_native_metal_archive_rs,
        ("am", "NativeBridgeMetalFrontend.mm"): patch_frontend_mm,
        ("plugin", "g1-RedwoodMetalPlugin.mm"): patch_plugin_mm,
    }
    group_diffs: dict[str, list[str]] = {"am": [], "plugin": []}
    for (group, rel), fn in patchers.items():
        snap = PRE_DIR / f"{group}__{rel.replace('/', '__')}"
        dst = target_path(group, rel)
        base = snap.read_text(encoding="utf-8")
        patched = fn(base)
        write_if_changed(dst, patched)
        group_diffs[group].extend(
            difflib.unified_diff(
                base.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
    for grp, out_p in (("am", PATCH_G20R3_AM_OUT), ("plugin", PATCH_G20R3_PLUGIN_OUT)):
        txt = "".join(group_diffs[grp])
        assert txt.strip(), f"Empty diff for {grp}"
        out_p.write_text(txt, encoding="utf-8", newline="\n")
        print(f"Exported {out_p} ({out_p.stat().st_size:,} B)", flush=True)


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 2) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env.pop("METAL2VULKAN_FB_GMEM", None)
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


def run_all_tests(rid: str) -> None:
    assert LAVAPIPE_ICD.exists(), f"Missing Mesa Lavapipe ICD: {LAVAPIPE_ICD}"
    env_unit = bridge_env(rid, for_ios=False, jobs=2)

    print("=== [TEST 1/6] AdrenoMetal bridge host unit tests (incl. archive roundtrip & M18-1r2) ===", flush=True)
    out4 = run(
        [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
         "--lib", "--target-dir", str(HOST_TARGET_DIR)],
        env=env_unit, capture=True,
    )
    for line in out4.splitlines():
        if any(k in line for k in (
            "test result:", "archive_roundtrip", "publish_backoff_progression_and_reset",
            "publish_changed_is_incremental",
        )):
            print(" ", line)
    assert "test result: ok." in out4 and "0 failed;" in out4

    print("=== [TEST 2/6] AdrenoMetal Lavapipe E2E dual-track (FB_GMEM=0 & =1) ===", flush=True)
    for gmem_val in (None, "1"):
        env_lvp_am = bridge_env(rid, for_ios=False, jobs=2)
        env_lvp_am["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
        env_lvp_am["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
        if gmem_val is not None:
            env_lvp_am["METAL2VULKAN_FB_GMEM"] = gmem_val
        out5 = run(
            [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
             "--lib", "--target-dir", str(HOST_TARGET_DIR), "--", "--ignored", "--test-threads=1"],
            env=env_lvp_am, capture=True,
        )
        for line in out5.splitlines():
            if any(k in line for k in ("test result:", "e2e_lavapipe_empty_binary_archive")):
                print(f"  [FB_GMEM={gmem_val or '0'}]", line)
        assert "test result: ok." in out5 and "0 failed;" in out5 and "0 passed;" not in out5

    print("=== [TEST 3/6] Real Hiddify Impeller 58-shader E2E Verifier (FB_GMEM=1) ===", flush=True)
    env_imp = env_unit.copy()
    env_imp["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_imp["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_imp["METAL2VULKAN_FB_GMEM"] = "1"
    out_imp = run([CARGO, "run", "--offline", "--quiet"], cwd=IMPELLER_CHECK_DIR, env=env_imp, capture=True)
    assert "IMPELLER_E2E_ALL_PASS (FB_GMEM=1)" in out_imp
    print("  IMPELLER_E2E_ALL_PASS (FB_GMEM=1)", flush=True)

    print("=== [TEST 4/6] Wave A Lavapipe Verifier (0090 + 0091 + RGB9E5) ===", flush=True)
    env_wa = env_unit.copy()
    env_wa["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_wa["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_wa["METAL2VULKAN_FB_GMEM"] = "1"
    out_wa = run(
        [CARGO, "run", "--offline", "--quiet", "--target-dir", str(HOST_TARGET_DIR)],
        cwd=WAVEA_CHECK_DIR, env=env_wa, capture=True,
    )
    assert "WAVEA_LAVAPIPE_ALL_PASS" in out_wa
    print("  WAVEA_LAVAPIPE_ALL_PASS", flush=True)

    print("=== [TEST 5/6] ALL 10 Host C++ ASan+UBSan suites (G20r3-v58 + G19 + G17 + G16 + G14 + G13 + G12 + G11 + G1 + G5) ===", flush=True)
    host_env = os.environ.copy()
    host_env["REDWOOD_GPU2_INC"] = str(WORK_ROOT)
    host_env["REDWOOD_LRU_HEADER_DIR"] = str(WORK_ROOT)
    for test_script, extra in (
        ("test_gpu_g20r3_v58_host.py", ["--check-source"]),
        ("test_gpu_g19_v36r2_host.py", ["--check-source"]),
        ("test_gpu_g17_wavea_host.py", ["--check-source"]),
        ("test_gpu_g16_impeller_host.py", []),
        ("test_gpu_g14_v27_host.py", []),
        ("test_gpu_g13_v26_host.py", []),
        ("test_gpu_g12_v25_host.py", []),
        ("test_metal_g11_v24_host.py", []),
        ("test_metal_plugin_g1_host.py", []),
        ("test_gpu_g5_host.py", []),
    ):
        p = ROOT / "scripts" / test_script
        assert p.exists(), f"Missing host test script: {p}"
        run(["python3", str(p)] + extra, env=host_env)


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=2)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j2", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.exists(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)
    return BRIDGE_A


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for i in range(1, 16):
        p = OUT_DIR / f"libvulkan_freedreno_gpu{i}.dylib"
        if p.exists():
            preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)

    apply_g20r3_v58_patches()

    rid = compute_runtime_id()
    print(f"Runtime ID (v58 G20r3): {rid}", flush=True)
    assert rid == EXPECTED_GPU17_RID, f"Expected exact gpu17/gpu19/gpu20r2 Runtime ID {EXPECTED_GPU17_RID}, got {rid}!"

    if not args.skip_tests:
        run_all_tests(rid)

    print("=== [TEST 6/6] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26.primelist"
    shutil.copy2(PRIMELIST_SRC, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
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
    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)])
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)])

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
        ]
    )
    run([STRIP, "-x", str(bundle_bin)])
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)])
    run([CODESIGN, "-v", str(bundle_bin)])
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)])

    ft = run(["file", str(OUT_BIN)], capture=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True)
    assert "__primelist" in sect
    print(f"  __DATA,__primelist section OK ({n_prime} entries)")
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58",
        b"system binary archive (foreign Apple format) opened empty",
        b"NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE",
        b"/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        b"/System/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        b"/private/preboot/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        b"NATIVE_METAL_SURFACE_FLUSH",
        EXPECTED_GPU17_RID.encode("ascii"),
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu20r3"
        print(f"  marker OK: {m.decode('ascii')}")
    for forbidden in (
        b"tu-host-omit-clean=0",
        b"TU_DARWIN_HOST_OMIT_CLEAN",
        b"TU_DARWIN_WAIT_ANY_LEGACY_SLICE",
        b"/System/Library/PrivateFrameworks/\x00",
    ):
        assert forbidden not in raw, f"Forbidden marker still present: {forbidden!r}"

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        got = sha256_file(p)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {rid} (matches gpu17/gpu19/gpu20r2 -> ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu20r3 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    for p in (PATCH_G20R3_AM_OUT, PATCH_G20R3_PLUGIN_OUT):
        print(f"SHA256 {p.name} = {sha256_file(p)} ({p.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU20R3_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
