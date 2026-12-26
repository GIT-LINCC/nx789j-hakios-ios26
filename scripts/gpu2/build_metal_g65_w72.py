#!/usr/bin/env python3
"""Build RedwoodMetal_gpu65 (Wave-72 P0 + P1: Precision Core-UI Primelist, Stale Cache GC,
and Daemon vs HeavyGame VkPipelineCache Isolation).

P0 (Zero-Risk Dead-Weight Elimination):
  1. Slim embedded __DATA,__primelist from 129 bloated libraries (23.1 min cold prime on live
     NX789J including Apple Watch, Fitness+, 75.5 MiB MPSNDArray, Espresso, SceneKit) down to
     28 curated core desktop/compositor/UI libraries (~37 s cold prime, ~37x faster).
  2. Wire reapStaleRuntimeCaches() (RedwoodDiskCacheLRU.h) into backboardd's boot cache-LRU
     thread and redwood_metal_prime_worker_run() (kill-switch: gpu-cache-gc=0) to automatically
     reap orphaned historical runtime-* directories (e.g. 243 MiB of dead pipelines-* blobs),
     stale numeric pipelines-<pid>.log files, compact append-only prime-{done,fn2,refused2,bad}
     history (18.1 MiB -> ~100 KiB), and rotate oversized prime.log.

P1 (Same-Driver Daemon VkPipelineCache Isolation):
  3. Patch metal2vulkan-runtime/src/cache.rs so M2V_PIPELINE_CACHE_SCOPE=daemon isolates
     system daemons (backboardd, SpringBoard, redwood-metal-primer) onto a lightweight
     pipelines-daemon-<64hex> VkPipelineCache (kill-switch: m2v-daemon-pcache=0), while
     AppMedium & HeavyGame keep pipelines-<64hex> untouched.
  4. Preserve the exact g63-b7f25b7df24e Runtime ID (zero shader/AIR/SPIR-V semantic change!)
     so all existing on-device HeavyGame caches (e.g. Wuthering Waves 652 MiB g14 + 70 MiB
     pipelines-<64hex>) stay 100% warm with ZERO recompilation.
  5. Preserve all historical RedwoodMetal_gpu* and libnative_metal_bridge_gpu* artifacts intact.
"""
from __future__ import annotations

import argparse
import difflib
from pathlib import Path
import shutil
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_metal_g62_w68 as g62  # noqa: E402
import build_metal_g63_w69 as g63  # noqa: E402
import build_metal_g64_w70 as g64  # noqa: E402

WORK_ROOT = g63.WORK_ROOT
AM_DIR = g63.AM_DIR
M2V_DIR = g63.M2V_DIR
BB_DIR = g63.BB_DIR
OUT_DIR = g63.OUT_DIR
OUT_BRIDGE = g63.OUT_BRIDGE
HOST_TARGET_DIR = g63.HOST_TARGET_DIR
TARGET_DIR = g63.TARGET_DIR

BP_DIR = WORK_ROOT / "build-plugin-g65"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu65.a"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu65"
OUT_PATCH = OUT_DIR / "g65-w72-cache-isolation.patch"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g65-w72"

SYNC_ROOT = Path("/root/hakios-nx789j-sysopt/sync")
REPO_PRIMELIST = SYNC_ROOT / "patches/gpu2/nx789j_ios26_g65.primelist"
REPO_LRU_H = SYNC_ROOT / "patches/gpu2/RedwoodDiskCacheLRU.h"


def patch_cache_rs_w72(src: str) -> str:
    """Add M2V_PIPELINE_CACHE_SCOPE-scoped VkPipelineCache blob naming & isolated prune_blobs."""
    old_block = """/// The name of the blob of a device whose driver writes the pipeline cache header `header`: the
/// whole header in hex, opaque bytes.
pub(crate) fn blob_name(header: &[u8; 32]) -> String {
    format!("{BLOB}-{}", hex(header))
}

/// Removes the blobs in `dir` past the [`BLOBS_KEPT`] most recently written, the blob named `own`
/// counted among the kept
/// whether or not it is there yet. A temporary file, and anything not named as a blob, stays.
pub(crate) fn prune_blobs(dir: &Path, own: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut others: Vec<(SystemTime, PathBuf)> = (entries.flatten())
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            let digits = name.strip_prefix(BLOB)?.strip_prefix('-')?;
            let blob = digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
            (blob && name != own).then_some(())?;
            let time = entry.metadata().and_then(|meta| meta.modified()).ok()?;
            Some((time, entry.path()))
        })
        .collect();
    others.sort_unstable_by_key(|(time, _)| std::cmp::Reverse(*time));
    for (_, path) in others.into_iter().skip(BLOBS_KEPT - 1) {
        let _ = fs::remove_file(path);
    }
}"""

    new_block = """/// Wave-72 (P1): Resolve optional sanitized pipeline-cache scope prefix from
/// `M2V_PIPELINE_CACHE_SCOPE` (e.g. `daemon` -> `pipelines-daemon-`). Invalid, uppercase,
/// empty, or overly long tokens safely fall back to the default `pipelines-` prefix.
pub(crate) fn blob_prefix_for_scope(scope: Option<&str>) -> String {
    match scope {
        Some(tag)
            if !tag.is_empty()
                && tag.len() <= 16
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()) =>
        {
            format!("{BLOB}-{tag}-")
        }
        _ => format!("{BLOB}-"),
    }
}

/// Pure testable helper returning `<blob_prefix><64-hex-header>` for a given optional scope.
pub(crate) fn blob_name_for_scope(header: &[u8; 32], scope: Option<&str>) -> String {
    format!("{}{}", blob_prefix_for_scope(scope), hex(header))
}

/// The name of the blob of a device whose driver writes the pipeline cache header `header`: the
/// whole header in hex, opaque bytes, optionally scoped by `M2V_PIPELINE_CACHE_SCOPE`.
pub(crate) fn blob_name(header: &[u8; 32]) -> String {
    let scope = std::env::var("M2V_PIPELINE_CACHE_SCOPE").ok();
    blob_name_for_scope(header, scope.as_deref())
}

/// Removes the blobs in `dir` matching `own`'s scope prefix past the [`BLOBS_KEPT`] most recently
/// written, the blob named `own` counted among the kept whether or not it is there yet. Blobs of
/// other scopes (e.g. `pipelines-daemon-*` vs `pipelines-*`), temporary files, and anything else
/// stay untouched.
pub(crate) fn prune_blobs(dir: &Path, own: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let default_prefix = format!("{BLOB}-");
    let prefix = own
        .len()
        .checked_sub(64)
        .filter(|&n| own.starts_with(&default_prefix) && own[..n].ends_with('-'))
        .map_or(default_prefix.as_str(), |n| &own[..n]);
    let mut others: Vec<(SystemTime, PathBuf)> = (entries.flatten())
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            let digits = name.strip_prefix(prefix)?;
            let blob = digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
            (blob && name != own).then_some(())?;
            let time = entry.metadata().and_then(|meta| meta.modified()).ok()?;
            Some((time, entry.path()))
        })
        .collect();
    others.sort_unstable_by_key(|(time, _)| std::cmp::Reverse(*time));
    for (_, path) in others.into_iter().skip(BLOBS_KEPT - 1) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod w72_blob_scope_tests {
    use super::*;

    #[test]
    fn blob_name_scopes_and_sanitizes() {
        let hdr = [0xabu8; 32];
        let def = blob_name_for_scope(&hdr, None);
        assert!(def.starts_with("pipelines-"));
        assert_eq!(def.len(), "pipelines-".len() + 64);

        let daemon = blob_name_for_scope(&hdr, Some("daemon"));
        assert!(daemon.starts_with("pipelines-daemon-"));
        assert_eq!(daemon.len(), "pipelines-daemon-".len() + 64);
        assert_eq!(&daemon["pipelines-daemon-".len()..], &def["pipelines-".len()..]);

        for bad in ["", "../evil", "DAEMON", "a_b", "a-b", "0123456789abcdefg"] {
            assert_eq!(blob_name_for_scope(&hdr, Some(bad)), def, "bad scope {bad:?}");
        }
    }

    #[test]
    fn prune_blobs_never_cross_evicts_other_scope() {
        let dir = std::env::temp_dir().join(format!("m2v-w72-scope-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let game_blob = blob_name_for_scope(&[0x11; 32], None);
        fs::write(dir.join(&game_blob), b"game-70mb-blob").unwrap();

        let mut daemon_blobs = Vec::new();
        for i in 0u8..6 {
            let name = blob_name_for_scope(&[0x20 + i; 32], Some("daemon"));
            fs::write(dir.join(&name), format!("daemon-{i}")).unwrap();
            daemon_blobs.push(name);
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        let own_daemon = daemon_blobs.last().unwrap();
        prune_blobs(&dir, own_daemon);

        // Game blob MUST survive daemon prune completely untouched
        assert!(dir.join(&game_blob).is_file(), "game blob was evicted by daemon prune!");
        let kept_daemon: Vec<_> = daemon_blobs.iter().filter(|n| dir.join(n).is_file()).collect();
        assert_eq!(kept_daemon.len(), BLOBS_KEPT);
        assert!(dir.join(own_daemon).is_file());

        // Pruning game scope MUST leave daemon blobs untouched
        let own_game = blob_name_for_scope(&[0x12; 32], None);
        for i in 0u8..5 {
            let g = blob_name_for_scope(&[0x30 + i; 32], None);
            fs::write(dir.join(&g), b"old-game").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        prune_blobs(&dir, &own_game);
        assert!(dir.join(own_daemon).is_file(), "daemon blob was evicted by game prune!");

        let _ = fs::remove_dir_all(&dir);
    }
}"""

    return g62.replace_once(src, old_block, new_block, "cache.rs w72 scoped blob_name & prune_blobs")


def patch_plugin_mm_w72(src: str) -> str:
    src = g64.patch_plugin_mm_w70(src)
    src = g62.replace_once(src, g64.COMPONENT_ID, COMPONENT_ID, "plugin component ID g65-w72")
    src = g62.replace_once(src, "G63-w69+G64-w70", "G63-w69+G64-w70+G65-w72", "plugin log tag G65-w72")

    # 1. P1: Set M2V_PIPELINE_CACHE_SCOPE=daemon for Daemon / RenderServer / PrimerWorker
    src = g62.replace_once(
        src,
        '    else if (isAppMedium) setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "2", 0);\n'
        '    else setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "0", 0);\n'
        '}',
        '    else if (isAppMedium) setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "2", 0);\n'
        '    else setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "0", 0);\n'
        '\n'
        '    // G65/w72 (P1): Isolate Daemon/RenderServer/Primer VkPipelineCache into pipelines-daemon-<hex>\n'
        '    // so backboardd/SpringBoard stay lightweight (~3-6 MiB) instead of loading 70+ MiB 3D game blobs,\n'
        '    // while keeping runtime-g63-* translations/renders 100% shared (kill-switch: m2v-daemon-pcache=0).\n'
        '    if (bootArgSet("m2v-daemon-pcache=0")) {\n'
        '        unsetenv("M2V_PIPELINE_CACHE_SCOPE");\n'
        '    } else if (isRenderServer || isPrimerWorker || appTier == AppRenderTier::Daemon) {\n'
        '        setenv("M2V_PIPELINE_CACHE_SCOPE", "daemon", 0);\n'
        '    } else {\n'
        '        unsetenv("M2V_PIPELINE_CACHE_SCOPE");\n'
        '    }\n'
        '}',
        "plugin w72 daemon pipeline-cache scope env",
    )

    # 2. P0: Wire stale runtime-* & prime-* GC into scheduleDiskCacheLruPruneOnce (Daemon/RenderServer/Primer only)
    src = g62.replace_once(
        src,
        "static void scheduleDiskCacheLruPruneOnce(const std::string &cacheDir, uint64_t capMB) {\n"
        "    if (cacheDir.empty()) return;\n"
        '    if (const char *dis = getenv("REDWOOD_DISK_LRU"); dis && !strcmp(dis, "0")) return;\n'
        "    static std::atomic<bool> gScheduled{false};\n"
        "    if (gScheduled.exchange(true, std::memory_order_acq_rel)) return;\n"
        "\n"
        "    struct Args {\n"
        "        std::string dir;\n"
        "        uint64_t capMB;\n"
        "    };\n"
        "    auto *args = new Args{cacheDir, capMB};\n"
        "    pthread_attr_t attr;\n"
        "    pthread_attr_init(&attr);\n"
        "    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);\n"
        "    pthread_attr_set_qos_class_np(&attr, QOS_CLASS_BACKGROUND, 0);\n"
        "    pthread_t th = nullptr;\n"
        "    if (pthread_create(&th, &attr, [](void *raw) -> void * {\n"
        "            auto *a = static_cast<Args *>(raw);\n"
        '            pthread_setname_np("redwood-cache-lru");\n'
        "            DiskCachePruneOptions opt;\n"
        "            opt.maxBytes = a->capMB << 20;\n"
        "            opt.targetBytes = computeLruTargetBytes(opt.maxBytes);\n"
        "            DiskCachePruneStats st = pruneDiskCacheLRU(a->dir.c_str(), opt);",
        "static void runStaleCacheGcIfEnabled(const std::string &cacheDir, const char *who) {\n"
        "    if (cacheDir.empty() || bootArgSet(\"gpu-cache-gc=0\")) return;\n"
        "    const char *rid = nmb_runtime_build();\n"
        "    if (!rid || !rid[0]) return;\n"
        "    const std::string bid = prime::buildId();\n"
        "    StaleCacheGcOptions gcOpt;\n"
        "    gcOpt.activeRuntimeId = rid;\n"
        "    gcOpt.activeBuildId = bid.empty() ? nullptr : bid.c_str();\n"
        "    const StaleCacheGcStats gst = reapStaleRuntimeCaches(cacheDir.c_str(), gcOpt);\n"
        "    if (!gst.skipped && (gst.staleRuntimeDirsRemoved > 0 || gst.staleLogsRemoved > 0 ||\n"
        "                         gst.primeFilesCompacted > 0 || gst.primeLogRotated)) {\n"
        "        consoleLog(\"redwood-metal[%s %d]: stale-gc %s active=%s rt_dirs=%llu (%lluK) logs=%llu (%lluK) prime_files=%llu dropped=%llu saved=%lluK rot=%u\\n\",\n"
        "                   who ? who : \"\", getpid(), cacheDir.c_str(), rid,\n"
        "                   (unsigned long long)gst.staleRuntimeDirsRemoved,\n"
        "                   (unsigned long long)(gst.staleRuntimeBytesReclaimed >> 10),\n"
        "                   (unsigned long long)gst.staleLogsRemoved,\n"
        "                   (unsigned long long)(gst.staleLogBytesReclaimed >> 10),\n"
        "                   (unsigned long long)gst.primeFilesCompacted,\n"
        "                   (unsigned long long)gst.primeLinesDropped,\n"
        "                   (unsigned long long)(gst.primeBytesReclaimed >> 10),\n"
        "                   gst.primeLogRotated ? 1u : 0u);\n"
        "    }\n"
        "}\n"
        "\n"
        "static void scheduleDiskCacheLruPruneOnce(const std::string &cacheDir, uint64_t capMB, bool runStaleGc) {\n"
        "    if (cacheDir.empty()) return;\n"
        '    if (const char *dis = getenv("REDWOOD_DISK_LRU"); dis && !strcmp(dis, "0")) return;\n'
        "    static std::atomic<bool> gScheduled{false};\n"
        "    if (gScheduled.exchange(true, std::memory_order_acq_rel)) return;\n"
        "\n"
        "    struct Args {\n"
        "        std::string dir;\n"
        "        uint64_t capMB;\n"
        "        bool runStaleGc;\n"
        "    };\n"
        "    auto *args = new Args{cacheDir, capMB, runStaleGc};\n"
        "    pthread_attr_t attr;\n"
        "    pthread_attr_init(&attr);\n"
        "    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);\n"
        "    pthread_attr_set_qos_class_np(&attr, QOS_CLASS_BACKGROUND, 0);\n"
        "    pthread_t th = nullptr;\n"
        "    if (pthread_create(&th, &attr, [](void *raw) -> void * {\n"
        "            auto *a = static_cast<Args *>(raw);\n"
        '            pthread_setname_np("redwood-cache-lru");\n'
        "            if (a->runStaleGc) {\n"
        "                runStaleCacheGcIfEnabled(a->dir, getprogname() ?: \"\");\n"
        "            }\n"
        "            DiskCachePruneOptions opt;\n"
        "            opt.maxBytes = a->capMB << 20;\n"
        "            opt.targetBytes = computeLruTargetBytes(opt.maxBytes);\n"
        "            DiskCachePruneStats st = pruneDiskCacheLRU(a->dir.c_str(), opt);",
        "plugin w72 runStaleCacheGcIfEnabled & scheduleDiskCacheLruPruneOnce",
    )

    src = g62.replace_once(
        src,
        "    if (!gCacheDirectory.empty()) {\n"
        "        scheduleDiskCacheLruPruneOnce(gCacheDirectory, diskLruCapMB);\n"
        "    }",
        "    if (!gCacheDirectory.empty()) {\n"
        "        scheduleDiskCacheLruPruneOnce(gCacheDirectory, diskLruCapMB, isRenderServer || isPrimerWorker);\n"
        "    }",
        "plugin w72 scheduleDiskCacheLruPruneOnce caller",
    )

    # 3. Also run stale-cache GC in redwood_metal_prime_worker_run right before prime::run()
    src = g62.replace_once(
        src,
        "        @autoreleasepool {\n"
        "            prime::run(a->dev, a->cacheDir, a->delaySec, a->listPath, a->fillsSystem);\n"
        "        }",
        "        @autoreleasepool {\n"
        '            redwood::runStaleCacheGcIfEnabled(a->cacheDir, "primer");\n'
        "            prime::run(a->dev, a->cacheDir, a->delaySec, a->listPath, a->fillsSystem);\n"
        "        }",
        "plugin w72 primer worker stale-gc hook",
    )

    # 4. Log PCACHE_SCOPE in backboardd startup banner
    src = g62.replace_once(
        src,
        'NATIVE_F2I=%s PRE_SZ=%s)\\n",',
        'NATIVE_F2I=%s PRE_SZ=%s PCACHE_SCOPE=%s)\\n",',
        "plugin w72 banner format PCACHE_SCOPE",
    )
    src = g62.replace_once(
        src,
        '                   getenv("METAL2VULKAN_PRECOMPILE_SIZED") ?: "0");',
        '                   getenv("METAL2VULKAN_PRECOMPILE_SIZED") ?: "0",\n'
        '                   getenv("M2V_PIPELINE_CACHE_SCOPE") ?: "default");',
        "plugin w72 banner arg PCACHE_SCOPE",
    )
    return src


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = g62.sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = g62.sha256_file(bp)
    assert "RedwoodMetal_gpu64" in preserved, "Missing RedwoodMetal_gpu64!"
    assert "bridge/libnative_metal_bridge_gpu63.a" in preserved, "Missing libnative_metal_bridge_gpu63.a!"
    assert REPO_PRIMELIST.is_file(), f"Missing {REPO_PRIMELIST}"
    assert REPO_LRU_H.is_file(), f"Missing {REPO_LRU_H}"

    fe_o = g63.BP_DIR / "NativeBridgeMetalFrontend.o"
    assert fe_o.is_file(), f"Missing {fe_o}!"

    # Apply g63 patches + w72 cache.rs patch cleanly via snapshot_or_restore
    all_diffs: list[str] = []
    lru_work = WORK_ROOT / "RedwoodDiskCacheLRU.h"
    old_lru = g62.snapshot_or_restore(lru_work, "RedwoodDiskCacheLRU.h")
    new_lru = REPO_LRU_H.read_text(encoding="utf-8")
    if lru_work.read_text(encoding="utf-8") != new_lru:
        lru_work.write_text(new_lru, encoding="utf-8", newline="\n")
    all_diffs.extend(
        difflib.unified_diff(
            old_lru.splitlines(keepends=True),
            new_lru.splitlines(keepends=True),
            "a/RedwoodDiskCacheLRU.h",
            "b/RedwoodDiskCacheLRU.h",
            n=3,
        )
    )

    patches = [
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/llvm.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/llvm.rs", g62.patch_air_llvm_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/mod.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/mod.rs", g62.patch_air_intrinsics_mod_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/bitcode/function.rs", "metal2vulkan/crates/metal2vulkan-air/src/bitcode/function.rs", g62.patch_air_bitcode_function_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/ir/verify.rs", "metal2vulkan/crates/metal2vulkan-air/src/ir/verify.rs", g62.patch_air_verify_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/tests.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs", g62.patch_air_intrinsics_tests_rs),
        (M2V_DIR / "crates/metal2vulkan/src/library/function.rs", "metal2vulkan/crates/metal2vulkan/src/library/function.rs", g63.patch_function_rs_w69),
        (M2V_DIR / "crates/metal2vulkan/tests/api_signatures.tsv", "metal2vulkan/crates/metal2vulkan/tests/api_signatures.tsv", g62.patch_api_signatures_tsv),
        (M2V_DIR / "crates/metal2vulkan/src/tests/library_hash_beside.rs", "metal2vulkan/crates/metal2vulkan/src/tests/library_hash_beside.rs", g62.patch_library_hash_beside_rs),
        (M2V_DIR / "crates/metal2vulkan-runtime/src/render.rs", "metal2vulkan/crates/metal2vulkan-runtime/src/render.rs", g63.patch_render_rs_w69),
        (M2V_DIR / "crates/metal2vulkan-runtime/src/cache.rs", "metal2vulkan/crates/metal2vulkan-runtime/src/cache.rs", patch_cache_rs_w72),
        (AM_DIR / "bridge/NativeMetalLibrary.rs", "AdrenoMetal/bridge/NativeMetalLibrary.rs", g62.patch_native_metal_library_rs),
        (AM_DIR / "bridge/NativeMetalObjects.h", "AdrenoMetal/bridge/NativeMetalObjects.h", g62.patch_native_metal_objects_h),
        (AM_DIR / "bridge/NativeMetalObjects.rs", "AdrenoMetal/bridge/NativeMetalObjects.rs", g62.patch_native_metal_objects_rs),
        (AM_DIR / "NativeBridgeMetalFrontend.mm", "AdrenoMetal/NativeBridgeMetalFrontend.mm", g63.patch_frontend_mm_w69),
        (AM_DIR / "bridge/m48_wave1_host.mm", "AdrenoMetal/bridge/m48_wave1_host.mm", lambda s: g62.patch_host_stub(s, "m48_wave1_host.mm")),
        (AM_DIR / "bridge/surface_use_cmdbuf_host.mm", "AdrenoMetal/bridge/surface_use_cmdbuf_host.mm", lambda s: g62.patch_host_stub(s, "surface_use_cmdbuf_host.mm")),
        (AM_DIR / "bridge/dawn_metal_selectors_host.mm", "AdrenoMetal/bridge/dawn_metal_selectors_host.mm", lambda s: g62.patch_host_stub(s, "dawn_metal_selectors_host.mm")),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm_w72),
    ]
    for path, key, fn in patches:
        old = g62.snapshot_or_restore(path, key)
        new = fn(old)
        if not path.exists() or path.read_text(encoding="utf-8") != new:
            path.write_text(new, encoding="utf-8", newline="\n")
        if key in ("metal2vulkan/crates/metal2vulkan-runtime/src/cache.rs", "g1-RedwoodMetalPlugin.mm"):
            base_for_diff = g64.patch_plugin_mm_w70(old) if key == "g1-RedwoodMetalPlugin.mm" else old
            all_diffs.extend(
                difflib.unified_diff(
                    base_for_diff.splitlines(keepends=True),
                    new.splitlines(keepends=True),
                    f"a/{key}",
                    f"b/{key}",
                    n=3,
                )
            )

    OUT_PATCH.write_text("".join(all_diffs), encoding="utf-8", newline="\n")
    print(f"Exported {OUT_PATCH} ({OUT_PATCH.stat().st_size:,} B)", flush=True)

    # Preserve exact g63 Runtime ID (shader translation/AIR/SPIR-V semantics unchanged!)
    rid = g63.compute_runtime_id()
    assert rid == "g63-b7f25b7df24e", f"Unexpected Runtime ID drift: {rid} (expected g63-b7f25b7df24e)"
    print(f"Preserved Runtime ID = {rid} (zero game shader cache invalidation)", flush=True)

    if not args.skip_tests:
        env_host = g63.bridge_env(rid, for_ios=False, jobs=4)
        env_host["NMB_COMPONENT_ID"] = COMPONENT_ID
        print("=== [TEST 1/1] metal2vulkan-runtime w72_blob_scope_tests ===", flush=True)
        g62.run(
            [
                g62.CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan-runtime",
                "--lib", "w72_blob_scope_tests",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )

    # Build libnative_metal_bridge_gpu65.a for iOS arm64e
    print("=== [BUILD 1/2] Cross-compiling libnative_metal_bridge_gpu65.a (arm64e-apple-ios) ===", flush=True)
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env_ios = g63.bridge_env(rid, for_ios=True, jobs=4)
    env_ios["NMB_COMPONENT_ID"] = COMPONENT_ID
    g62.run(
        [
            g62.CARGO, "+nightly", "build", "--release", "-j4", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(g62.RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env_ios,
        timeout=600,
    )
    built_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert built_a.is_file(), f"Missing {built_a}"
    shutil.copy2(built_a, BRIDGE_A)
    print(f"Staged {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B)", flush=True)

    # Compile g1-RedwoodMetalPlugin.mm + link RedwoodMetal_gpu65 with slim 28-lib primelist
    print("=== [BUILD 2/2] Compiling & linking RedwoodMetal_gpu65 ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    plugin_g65_mm = BP_DIR / "g1-RedwoodMetalPlugin.mm"
    shutil.copy2(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", plugin_g65_mm)

    primelist_path = BP_DIR / "nx789j_ios26_g65.primelist"
    shutil.copy2(REPO_PRIMELIST, primelist_path)

    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        g62.CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(g62.RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(g62.RO_GEN_DIR), "-I", str(g62.RO_MESA_INC),
        "-x", "objective-c++",
    ]
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    g62.run(common_flags + ["-c", str(plugin_g65_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    g62.run(
        [
            g62.CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(g62.RO_SDK), f"--ld-path={g62.LD64}",
            "-bundle", "-fstack-protector-strong",
            str(g62.RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A),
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
    g62.run([g62.STRIP, "-x", str(bundle_bin)], timeout=60)
    g62.run([g62.CODESIGN, "-s", "-", "-f", str(bundle_bin)], timeout=60)
    g62.run([g62.CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)

    nm_out = g62.run([g62.LLVM_NM, "-gU", str(OUT_BIN)], capture=True)
    assert "_redwood_metal_prime_worker_run" in nm_out
    raw = OUT_BIN.read_bytes()
    for m in [
        b"G65-w72",
        b"G64-w70",
        b"G63-w69",
        b"M2V_PIPELINE_CACHE_SCOPE",
        b"m2v-daemon-pcache=0",
        b"gpu-cache-gc=0",
        b"stale-gc",
        b"g63-b7f25b7df24e",
    ]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu65"
    # Verify Watch/Fitness+/75MB MPSNDArray bloat removed from embedded __primelist
    for bloat in [b"WatchFacesWallpaperSupport", b"NanoTimeKit", b"SeymourUI", b"MPSNDArray"]:
        assert bloat not in raw, f"Unexpected bloated primelist entry {bloat!r} in RedwoodMetal_gpu65"

    for k, expected in preserved.items():
        actual_p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert g62.sha256_file(actual_p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu65 = {g62.sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU65_W72_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
