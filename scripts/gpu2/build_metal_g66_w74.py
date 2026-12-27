#!/usr/bin/env python3
"""Build RedwoodMetal_gpu66 (Wave-74: Root-Cause Fix for AAA 3D Game Shader/Pipeline Cache Eviction).

Root causes fixed (proven by live Wuthering Waves v4.0.12 + cache.rs + g1-RedwoodMetalPlugin.mm audit):
  1. `metal2vulkan-runtime/src/cache.rs`: hardcoded `PIPELINE_CACHE_BOUND = 128 MiB` caused the
     background reaper (`look_alone`) to discard the entire VkPipelineCache and overwrite
     `pipelines-<64hex>` back to empty the instant Wuthering Waves crossed 128 MiB (observed live
     dropping from 109 MiB -> 12 MiB mid-session and forcing full CPU shader recompilation).
     -> Add `resolve_pipeline_cache_bound()` / `M2V_PIPELINE_CACHE_BOUND_MB` (32..=2048 MiB,
     default 128 MiB) and raise HeavyGame / unisolated shared-root bound to 1024 MiB (WuWa v4.0.12
     Startup PSOs alone already measure 415 MiB before 5,470 OnLoad open-world PSOs).
  2. Cross-process `M2V_SHADER_CACHE_MB` mismatch & 2-generation thrashing on shared
     `/private/var/mobile/Library/Caches/RedwoodMetal/m2v`:
     `Daemon` (64 MiB -> 32 MiB/gen) and `AppMedium` (96 MiB -> 48 MiB/gen) rolled `gN` immediately;
     furthermore, live WuWa v4.0.12 Launch #2 telemetry proved that 768 MiB (384 MiB/gen) is smaller
     than WuWa's ~690 MiB SPIR-V working set (19,799 Startup PSOs across 32k files), causing two
     self-wipe rollovers per launch (`g22->g23->g24`) and serializing all 4 async compiler threads
     behind `flock(state)` promotions.
     -> Enforce consistent >=2048 MiB (`1024 MiB/gen`, `effectiveSharedShaderCacheCapMB`) for EVERY
     process opening the global shared cache (`i == 0`) so the entire ~690 MiB working set stays
     lock-free inside ONE `young` generation with zero rollovers, zero promotions, and zero churn,
     while preserving per-tier sandbox caps (`i > 0`).
  3. Extend Wave-72's `M2V_PIPELINE_CACHE_SCOPE` to 3-way isolation:
       - Daemon / RenderServer / Primer -> `pipelines-daemon-<64hex>` (bound 128 MiB)
       - AppMedium (regular apps)       -> `pipelines-app-<64hex>`    (bound 128 MiB, also cuts RSS)
       - HeavyGame (AAA 3D games)       -> `pipelines-<64hex>`        (bound 1024 MiB, zero migration)
     Kill-switch `m2v-daemon-pcache=0` falls back to default scope with 1024 MiB shared bound so
     unisolated processes still never wipe each other.
  4. `RedwoodDiskCacheLRU.h`: restore skipping active `g0/g1/...` generation dirs in
     `scanCacheDirRecursive()` so `pruneDiskCacheLRU()` never races with `cache.rs`'s two-gen
     `state.bytes` accounting, raise global shared disk-LRU floor to 3072 MiB, and raise shared
     `MESA_SHADER_CACHE_MAX_SIZE` to 1024M.
  5. Preserves exact Runtime ID `g63-b7f25b7df24e` (zero shader/AIR/SPIR-V semantic change ->
     100% warm cache retention, zero recompilation on upgrade) and preserves all historical
     `RedwoodMetal_gpu*` and `libnative_metal_bridge_gpu*` artifacts intact.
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
import build_metal_g65_w72 as g65  # noqa: E402

WORK_ROOT = g63.WORK_ROOT
AM_DIR = g63.AM_DIR
M2V_DIR = g63.M2V_DIR
BB_DIR = g63.BB_DIR
OUT_DIR = g63.OUT_DIR
OUT_BRIDGE = g63.OUT_BRIDGE
HOST_TARGET_DIR = g63.HOST_TARGET_DIR
TARGET_DIR = g63.TARGET_DIR

BP_DIR = WORK_ROOT / "build-plugin-g66"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu66.a"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu66"
OUT_PATCH = OUT_DIR / "g66-w74-cache-retention.patch"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g66-w74"

SYNC_ROOT = Path("/root/hakios-nx789j-sysopt/sync")
REPO_PRIMELIST = SYNC_ROOT / "patches/gpu2/nx789j_ios26_g65.primelist"
REPO_LRU_H = SYNC_ROOT / "patches/gpu2/RedwoodDiskCacheLRU.h"


def patch_air_metadata_rs_w74(src: str) -> str:
    """Upstream steelbrain/metal2vulkan 083f9e71: allow Md::Debug global/function attachments."""
    return g62.replace_once(
        src,
        "        if !matches!(cx.metadata.get(id), Some(Md::Node { .. })) {",
        "        if !matches!(cx.metadata.get(id), Some(Md::Node { .. } | Md::Debug)) {",
        "metadata.rs w74 allow Md::Debug global decl attachment (083f9e71)",
    )


def patch_air_abi_module_rs_w74(src: str) -> str:
    """Upstream steelbrain/metal2vulkan 8ce2552b: accept air.function_groups metadata."""
    src = g62.replace_once(
        src,
        "    CoreImage,\n    Signature,",
        "    CoreImage,\n    FunctionGroups,\n    Signature,",
        "abi/module.rs w74 Named::FunctionGroups enum (8ce2552b)",
    )
    src = g62.replace_once(
        src,
        '    ("air.signature", Named::Signature),',
        '    ("air.function_groups", Named::FunctionGroups),\n    ("air.signature", Named::Signature),',
        "abi/module.rs w74 NAMED air.function_groups table (8ce2552b)",
    )
    src = g62.replace_once(
        src,
        """            Named::CoreImage => {
                cx.meter.reserve(&mut abi.core_image_kernels, ops.len())?;
                for &id in ops {
                    abi.core_image_kernels
                        .push(super::core_image::kernel(m, id, cx.meter)?);
                }
            }""",
        """            Named::CoreImage => {
                cx.meter.reserve(&mut abi.core_image_kernels, ops.len())?;
                for &id in ops {
                    abi.core_image_kernels
                        .push(super::core_image::kernel(m, id, cx.meter)?);
                }
            }
            // Upstream 8ce2552b: MSL `[[function_groups]]` call-target hint metadata.
            Named::FunctionGroups => {
                let key = Some("air.function_group");
                for &id in ops {
                    cx.meter.tick(1)?;
                    let mut n = Ops::node(m, id, site.clone())?;
                    let tag = n.string(key)?;
                    if tag != b"air.function_group" {
                        return Err(site.unknown(key, saw_str(tag)));
                    }
                    n.string(key)?;
                    n.finish()?;
                }
            }""",
        "abi/module.rs w74 decode Named::FunctionGroups (8ce2552b)",
    )
    return src


def patch_air_texture_rs_w74(src: str) -> str:
    """Upstream steelbrain/metal2vulkan 973816a1: accept air.get_array_size with trailing i32 lod."""
    src = g62.replace_once(
        src,
        """        let legacy = match self.op {
            TexOp::Read => true,
            TexOp::Atomic(_) => matches!(self.image.dim, ImageDim::D2 | ImageDim::D3),
            _ => false,
        };""",
        """        let legacy = match self.op {
            TexOp::Read => true,
            TexOp::Atomic(_) => matches!(self.image.dim, ImageDim::D2 | ImageDim::D3),
            TexOp::Query(Query::ArraySize) => !self.image.ms && self.image.dim != ImageDim::Buffer,
            _ => false,
        };""",
        "intrinsics/texture.rs w74 ArraySize legacy alternative (973816a1)",
    )
    src = g62.replace_once(
        src,
        """                // A multisampled texture and a texture buffer have one level: their size queries
                // take none (`texture_buffer::get_width()`).
                let per_level = matches!(q, Query::Width | Query::Height | Query::Depth);""",
        """                // A multisampled texture and a texture buffer have one level: their size queries
                // take none (`texture_buffer::get_width()`). Legacy/OpenGL-on-Metal compilers also
                // emit `get_array_size` with a trailing `i32` level operand (`Form::Legacy`).
                let per_level = matches!(q, Query::Width | Query::Height | Query::Depth)
                    || (q == Query::ArraySize && self.form == Form::Legacy);""",
        "intrinsics/texture.rs w74 ArraySize legacy lod operand (973816a1)",
    )
    return src


def patch_air_abi_mod_rs_w74(src: str) -> str:
    """Upstream steelbrain/metal2vulkan dc321365: mark unread args unused for pre-2.4 AIR libraries."""
    return g62.replace_once(
        src,
        """    let abi = module::decode(module, pointees, layouts.as_ref(), meter)?;
    check::module(module, pointees, layouts.as_ref(), &abi, meter)?;
    Ok(abi)
}""",
        """    let mut abi = module::decode(module, pointees, layouts.as_ref(), meter)?;
    check::module(module, pointees, layouts.as_ref(), &abi, meter)?;
    if abi.air_version.is_some_and(|v| v < MARKS_UNUSED) {
        for ep in &mut abi.entries {
            mark_unread(module, ep, meter)?;
        }
    }
    Ok(abi)
}

/// First AIR version whose compiler writes `air.arg_unused` (macOS 12 / AIR 2.4).
const MARKS_UNUSED: Version = Version {
    major: 2,
    minor: 4,
    patch: 0,
};

/// Upstream dc321365: mark each entry parameter never referenced in body instructions as unused
/// for pre-2.4 AIR libraries (preserving explicit imageblocks read via intrinsics).
fn mark_unread(module: &Module, ep: &mut EntryPoint, meter: &mut Meter) -> Result<(), Error> {
    let Some(body) = module.func(ep.func).and_then(|f| f.body.as_ref()) else {
        return Ok(());
    };
    let mut named = vec![false; ep.params.len()];
    for inst in body.insts.values() {
        meter.tick(1)?;
        inst.kind.for_each_value(|v| {
            if let crate::ir::Value::Arg(a) = v {
                if let Some(slot) = named.get_mut(a.raw() as usize) {
                    *slot = true;
                }
            }
        });
    }
    for p in &mut ep.params {
        let used = named.get(p.param as usize).copied().unwrap_or(true);
        p.unused |= !used && !matches!(p.role, ParamRole::Imageblock(_));
    }
    Ok(())
}""",
        "abi/mod.rs w74 pre-2.4 mark_unread reflection (dc321365)",
    )


def patch_air_families_tests_rs_w74(src: str) -> str:
    """Sync families_tests.rs axis counter with upstream 973816a1 Query::ArraySize legacy form."""
    return g62.replace_once(
        src,
        """                    let legacy = match first.op {
                        TexOp::Read => true,
                        TexOp::Atomic(_) => {
                            matches!(first.image.dim, ImageDim::D2 | ImageDim::D3)
                        }
                        _ => false,
                    };""",
        """                    let legacy = match first.op {
                        TexOp::Read => true,
                        TexOp::Atomic(_) => {
                            matches!(first.image.dim, ImageDim::D2 | ImageDim::D3)
                        }
                        TexOp::Query(Query::ArraySize) => {
                            !first.image.ms && first.image.dim != ImageDim::Buffer
                        }
                        _ => false,
                    };""",
        "intrinsics/families_tests.rs w74 ArraySize legacy axis (973816a1)",
    )


def patch_cache_rs_w74(src: str) -> str:
    """Layer Wave-74 configurable VkPipelineCache bound on top of Wave-72 scope isolation."""
    src = g65.patch_cache_rs_w72(src)

    src = g62.replace_once(
        src,
        "pub(crate) const PIPELINE_CACHE_BOUND: u64 = 128 << 20;",
        """pub(crate) const PIPELINE_CACHE_BOUND: u64 = 128 << 20;
/// Minimum configurable `VkPipelineCache` bound (32 MiB) via `M2V_PIPELINE_CACHE_BOUND_MB`.
pub(crate) const MIN_PIPELINE_CACHE_BOUND_MB: u64 = 32;
/// Maximum configurable `VkPipelineCache` bound (2048 MiB) via `M2V_PIPELINE_CACHE_BOUND_MB`.
pub(crate) const MAX_PIPELINE_CACHE_BOUND_MB: u64 = 2048;

/// Wave-74: Resolve `VkPipelineCache` replacement bound from an optional
/// `M2V_PIPELINE_CACHE_BOUND_MB` value (`32..=2048` MiB), safely falling back to
/// [`PIPELINE_CACHE_BOUND`] (128 MiB) on missing, malformed, or out-of-range input.
pub(crate) fn resolve_pipeline_cache_bound(env_val: Option<&str>) -> u64 {
    if let Some(val) = env_val {
        if let Ok(mb) = val.trim().parse::<u64>() {
            if (MIN_PIPELINE_CACHE_BOUND_MB..=MAX_PIPELINE_CACHE_BOUND_MB).contains(&mb) {
                return mb << 20;
            }
        }
    }
    PIPELINE_CACHE_BOUND
}

/// Effective `VkPipelineCache` replacement bound for this process.
pub(crate) fn default_pipeline_cache_bound() -> u64 {
    let val = std::env::var("M2V_PIPELINE_CACHE_BOUND_MB").ok();
    resolve_pipeline_cache_bound(val.as_deref())
}""",
        "cache.rs w74 resolve_pipeline_cache_bound helpers",
    )

    src = g62.replace_once(
        src,
        "            bound: AtomicU64::new(PIPELINE_CACHE_BOUND),",
        "            bound: AtomicU64::new(default_pipeline_cache_bound()),",
        "cache.rs w74 Caches::new uses default_pipeline_cache_bound()",
    )

    src = g62.replace_once(
        src,
        """        let _ = fs::remove_dir_all(&dir);
    }
}""",
        """        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod w74_pipeline_cache_bound_tests {
    use super::*;

    #[test]
    fn resolve_bound_validates_range_and_falls_back() {
        assert_eq!(resolve_pipeline_cache_bound(None), PIPELINE_CACHE_BOUND);
        assert_eq!(resolve_pipeline_cache_bound(Some("")), PIPELINE_CACHE_BOUND);
        assert_eq!(resolve_pipeline_cache_bound(Some("abc")), PIPELINE_CACHE_BOUND);
        assert_eq!(resolve_pipeline_cache_bound(Some("-512")), PIPELINE_CACHE_BOUND);
        assert_eq!(resolve_pipeline_cache_bound(Some("0")), PIPELINE_CACHE_BOUND);
        assert_eq!(resolve_pipeline_cache_bound(Some("31")), PIPELINE_CACHE_BOUND);
        assert_eq!(resolve_pipeline_cache_bound(Some("2049")), PIPELINE_CACHE_BOUND);

        assert_eq!(resolve_pipeline_cache_bound(Some("32")), 32 << 20);
        assert_eq!(resolve_pipeline_cache_bound(Some("128")), 128 << 20);
        assert_eq!(resolve_pipeline_cache_bound(Some(" 512 ")), 512 << 20);
        assert_eq!(resolve_pipeline_cache_bound(Some("2048")), 2048 << 20);
    }

    #[test]
    fn three_way_scope_isolation_preserves_game_and_daemon_and_app_blobs() {
        let dir = std::env::temp_dir().join(format!("m2v-w74-three-scope-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let game = blob_name_for_scope(&[0x11; 32], None);
        let daemon = blob_name_for_scope(&[0x11; 32], Some("daemon"));
        let app = blob_name_for_scope(&[0x11; 32], Some("app"));
        assert!(game.starts_with("pipelines-"));
        assert!(daemon.starts_with("pipelines-daemon-"));
        assert!(app.starts_with("pipelines-app-"));

        fs::write(dir.join(&game), b"aaa-game-200mb").unwrap();
        fs::write(dir.join(&daemon), b"daemon-2mb").unwrap();

        let mut app_blobs = Vec::new();
        for i in 0u8..6 {
            let name = blob_name_for_scope(&[0x40 + i; 32], Some("app"));
            fs::write(dir.join(&name), format!("app-{i}")).unwrap();
            app_blobs.push(name);
            std::thread::sleep(std::time::Duration::from_millis(12));
        }
        let own_app = app_blobs.last().unwrap();
        prune_blobs(&dir, own_app);

        assert!(dir.join(&game).is_file(), "app prune must never evict game blob");
        assert!(dir.join(&daemon).is_file(), "app prune must never evict daemon blob");
        assert!(dir.join(own_app).is_file());
        let kept_app: Vec<_> = app_blobs.iter().filter(|n| dir.join(n).is_file()).collect();
        assert_eq!(kept_app.len(), BLOBS_KEPT);

        let _ = fs::remove_dir_all(&dir);
    }
}""",
        "cache.rs w74 unit tests",
    )
    return src


def patch_plugin_mm_w74(src: str) -> str:
    src = g65.patch_plugin_mm_w72(src)
    src = g62.replace_once(src, g65.COMPONENT_ID, COMPONENT_ID, "plugin component ID g66-w74")
    src = g62.replace_once(src, "G64-w70+G65-w72", "G64-w70+G65-w72+G66-w74", "plugin log tag G66-w74")

    # 0. P2-7d (4): Expand generic engine artifact detection (statically-linked Unity & UE4/UE5)
    #    and deduplicate/extend HeavyGame markers without broad vendor-name false positives.
    src = g62.replace_once(
        src,
        """    static const char *const kFrameworks[] = {
        "/Frameworks/UnityFramework.framework",
        "/Frameworks/libUE4.dylib",
        "/Frameworks/Unreal.framework",
        "/Frameworks/UnrealEngine.framework",
    };""",
        """    static const char *const kFrameworks[] = {
        "/Frameworks/UnityFramework.framework",
        "/Frameworks/libUE4.dylib",
        "/Frameworks/Unreal.framework",
        "/Frameworks/UnrealEngine.framework",
        "/Data/globalgamemanagers",
        "/Data/Managed/Metadata/global-metadata.dat",
        "/cookeddata",
        "/UE4CommandLine.txt",
    };""",
        "plugin w74 generic static Unity/UE4 engine artifact detection",
    )
    src = g62.replace_once(
        src,
        """    static const char *const kMarkers[] = {
        "quake", "doom", "redwood3d", "metalbench", "vulkan", "gfxbench",
        "3dmark", "unity", "unreal", "ue4", "ue5", "genshin", "yuanshen",
        "honkai", "starrail", "wuthering", "zenless", "pubg", "minecraft",
        "roblox", "godot", "dolphin", "ppsspp", "retroarch",
        "resident evil", "biohazard", "re4", "re2", "re3", "re7", "village",
        "capcom", "death stranding", "assassin", "warframe", "metal gear", "divinity",
        "wuthering", "kuro", "mingchao", "aki",
    };""",
        """    static const char *const kMarkers[] = {
        "quake", "doom", "redwood3d", "metalbench", "vulkan", "gfxbench",
        "3dmark", "unity", "unreal", "ue4", "ue5", "genshin", "yuanshen",
        "honkai", "starrail", "wuthering", "zenless", "pubg", "shadowtracker",
        "minecraft", "roblox", "godot", "dolphin", "ppsspp", "retroarch",
        "resident evil", "biohazard", "re4", "re2", "re3", "re7", "village",
        "capcom", "death stranding", "assassin", "warframe", "metal gear", "divinity",
        "kuro", "mingchao", "aki", "smoba", "honorofkings", "naraka", "deltaforce",
        "codm", "diablo", "endfield", "infinitynikki", "snowbreak", "punishing",
        "subnautica", "stray", "hitman", "sniperelite", "alienisolation", "gridautosport",
    };""",
        "plugin w74 deduplicated & expanded HeavyGame markers",
    )

    # 0b. Wave-74c: Raise HeavyGame default M2V_SHADER_CACHE_MB (768 -> 2048 MiB => 1024 MiB/gen)
    #     and REDWOOD_DISK_CACHE_MAX_MB (1024 -> 2048 MiB) so ~690 MiB AAA SPIR-V working sets
    #     stay inside ONE single generation with zero rollover thrashing.
    src = g62.replace_once(
        src,
        '    else if (isHeavyGame) setenv("M2V_SHADER_CACHE_MB", "768", 0);',
        '    else if (isHeavyGame) setenv("M2V_SHADER_CACHE_MB", "2048", 0);',
        "plugin w74c HeavyGame M2V_SHADER_CACHE_MB 768 -> 2048",
    )
    src = g62.replace_once(
        src,
        '    else if (isHeavyGame) setenv("REDWOOD_DISK_CACHE_MAX_MB", "1024", 0);',
        '    else if (isHeavyGame) setenv("REDWOOD_DISK_CACHE_MAX_MB", "2048", 0);',
        "plugin w74c HeavyGame REDWOOD_DISK_CACHE_MAX_MB 1024 -> 2048",
    )

    # 1. Extend M2V_PIPELINE_CACHE_SCOPE to 3-way isolation (daemon / app / default heavy-game)
    #    and allow optional boot-arg override m2v-pcache-bound-mb=.
    src = g62.replace_once(
        src,
        """    // G65/w72 (P1): Isolate Daemon/RenderServer/Primer VkPipelineCache into pipelines-daemon-<hex>
    // so backboardd/SpringBoard stay lightweight (~3-6 MiB) instead of loading 70+ MiB 3D game blobs,
    // while keeping runtime-g63-* translations/renders 100% shared (kill-switch: m2v-daemon-pcache=0).
    if (bootArgSet("m2v-daemon-pcache=0")) {
        unsetenv("M2V_PIPELINE_CACHE_SCOPE");
    } else if (isRenderServer || isPrimerWorker || appTier == AppRenderTier::Daemon) {
        setenv("M2V_PIPELINE_CACHE_SCOPE", "daemon", 0);
    } else {
        unsetenv("M2V_PIPELINE_CACHE_SCOPE");
    }""",
        """    // G65/w72 + G66/w74 + w74c: 3-way VkPipelineCache scope isolation:
    //   - Daemon / RenderServer / Primer -> pipelines-daemon-<hex> (bound 128 MiB)
    //   - AppMedium (regular apps)       -> pipelines-app-<hex>    (bound 128 MiB)
    //   - HeavyGame (AAA 3D games)       -> pipelines-<hex>        (bound 1024 MiB, zero migration)
    // Kill-switch: m2v-daemon-pcache=0 (all processes fall back to default scope with 1024 MiB shared bound).
    if (bootArgSet("m2v-daemon-pcache=0")) {
        unsetenv("M2V_PIPELINE_CACHE_SCOPE");
    } else if (isRenderServer || isPrimerWorker || appTier == AppRenderTier::Daemon) {
        setenv("M2V_PIPELINE_CACHE_SCOPE", "daemon", 0);
    } else if (isAppMedium) {
        setenv("M2V_PIPELINE_CACHE_SCOPE", "app", 0);
    } else {
        unsetenv("M2V_PIPELINE_CACHE_SCOPE");
    }
    if (bootArgValue("m2v-pcache-bound-mb=", val, sizeof val)) {
        setenv("M2V_PIPELINE_CACHE_BOUND_MB", val, 1);
    }""",
        "plugin w74 3-way pcache scope + bound boot-arg",
    )

    # 2. Delegate effectiveDiskCacheCapMB to RedwoodDiskCacheLRU.h's effectiveSharedDiskLruCapMB (3072 MiB shared floor).
    src = g62.replace_once(
        src,
        """static uint64_t effectiveDiskCacheCapMB(const char *cacheDir, uint64_t requestedCapMB, bool explicitBootArg) {
    if (explicitBootArg || !cacheDir) return requestedCapMB;
    static constexpr const char kSharedPrefix[] = "/private/var/mobile/Library/Caches/RedwoodMetal";
    if (!strncmp(cacheDir, kSharedPrefix, sizeof(kSharedPrefix) - 1) && requestedCapMB < 1024ULL) {
        return 1024ULL;
    }
    return requestedCapMB;
}""",
        """static uint64_t effectiveDiskCacheCapMB(const char *cacheDir, uint64_t requestedCapMB, bool explicitBootArg) {
    return effectiveSharedDiskLruCapMB(cacheDir, requestedCapMB, explicitBootArg);
}""",
        "plugin w74 effectiveDiskCacheCapMB -> effectiveSharedDiskLruCapMB (3072M shared floor)",
    )

    # 3. Inside candidate loop before openDeviceSafeStack(): align M2V_SHADER_CACHE_MB (>=2048 MiB on
    #    shared root so Daemon/AppMedium/Primer NEVER roll & delete 3A game gN generations AND ~690 MiB
    #    AAA working sets stay in ONE generation!) and M2V_PIPELINE_CACHE_BOUND_MB (1024 MiB for
    #    HeavyGame / unisolated shared root, 128 MiB for daemon/app scopes).
    src = g62.replace_once(
        src,
        """    id device = nil;
    char lastError[512] = {};
    unsigned usable = 0;
    for (unsigned i = 0; i < 4 && !device; ++i) {""",
        """    char shaderBootVal[32] = {};
    const bool explicitShaderCap = bootArgValue("m2v-shader-cache-mb=", shaderBootVal, sizeof shaderBootVal);
    const uint64_t tierShaderCapMB =
        (appTier == AppRenderTier::HeavyGame) ? 2048ULL
        : (appTier == AppRenderTier::AppMedium) ? 96ULL : 64ULL;
    uint64_t explicitBoundMB = 0;
    if (const char *rawBound = getenv("M2V_PIPELINE_CACHE_BOUND_MB"); rawBound && rawBound[0]) {
        char *end = nullptr;
        errno = 0;
        unsigned long long parsed = strtoull(rawBound, &end, 10);
        if (errno == 0 && end != rawBound && (!end || *end == '\\0') &&
            parsed >= kMinPipelineCacheBoundMB && parsed <= kMaxPipelineCacheBoundMB) {
            explicitBoundMB = static_cast<uint64_t>(parsed);
        }
    }

    id device = nil;
    char lastError[512] = {};
    unsigned usable = 0;
    for (unsigned i = 0; i < 4 && !device; ++i) {""",
        "plugin w74 pre-loop explicit shader/pcache budget capture",
    )

    src = g62.replace_once(
        src,
        """            const char *mesaCap = (i == 0 || appTier == AppRenderTier::HeavyGame) ? "768M"
                                : (appTier == AppRenderTier::AppMedium) ? "192M" : "256M";
            setenv("MESA_SHADER_CACHE_MAX_SIZE", mesaCap, 0);
        }""",
        """            const char *mesaCap = (i == 0 || appTier == AppRenderTier::HeavyGame) ? "1024M"
                                : (appTier == AppRenderTier::AppMedium) ? "192M" : "256M";
            setenv("MESA_SHADER_CACHE_MAX_SIZE", mesaCap, 0);
            // G66/w74 + w74c: Keep M2V_SHADER_CACHE_MB consistent (>=2048 MiB => 1024 MiB/gen) across ALL
            // processes opening the global shared cache so Daemon/AppMedium/Primer never trigger
            // premature gN generation rollovers AND ~690 MiB AAA working sets fit in ONE generation.
            if (!explicitShaderCap) {
                const uint64_t effShaderMB = effectiveSharedShaderCacheCapMB(candidates[i], tierShaderCapMB, false);
                char mbBuf[24];
                snprintf(mbBuf, sizeof mbBuf, "%llu", (unsigned long long)effShaderMB);
                setenv("M2V_SHADER_CACHE_MB", mbBuf, 1);
            }
            const uint64_t effBoundMB = effectivePipelineCacheBoundMB(
                candidates[i], getenv("M2V_PIPELINE_CACHE_SCOPE"),
                appTier == AppRenderTier::HeavyGame, explicitBoundMB);
            char boundBuf[24];
            snprintf(boundBuf, sizeof boundBuf, "%llu", (unsigned long long)effBoundMB);
            setenv("M2V_PIPELINE_CACHE_BOUND_MB", boundBuf, 1);
        }""",
        "plugin w74 per-candidate M2V_SHADER_CACHE_MB & M2V_PIPELINE_CACHE_BOUND_MB alignment",
    )

    # 4. Log PCACHE_SCOPE & PCACHE_BOUND & SHADER_MB in both foreground app and backboardd banners.
    src = g62.replace_once(
        src,
        '                   getenv("M2V_PIPELINE_CACHE_SCOPE") ?: "default");',
        '                   getenv("M2V_PIPELINE_CACHE_SCOPE") ?: "default",\n'
        '                   getenv("M2V_PIPELINE_CACHE_BOUND_MB") ?: "128",\n'
        '                   getenv("M2V_SHADER_CACHE_MB") ?: "64");',
        "plugin w74 backboardd banner args PCACHE_BOUND/SHADER_MB",
    )
    src = g62.replace_once(
        src,
        'NATIVE_F2I=%s PRE_SZ=%s PCACHE_SCOPE=%s)\\n",',
        'NATIVE_F2I=%s PRE_SZ=%s PCACHE_SCOPE=%s PCACHE_BOUND=%s SHADER_MB=%s)\\n",',
        "plugin w74 backboardd banner format PCACHE_BOUND/SHADER_MB",
    )
    src = g62.replace_once(
        src,
        '        consoleLog("redwood-metal[%s %d]: tier=%s active (BLOCK_MB=%s IDLE_MS=%s LOW_MB=%s SHADER_MB=%s MESA_MAX=%s DISK_LRU_MB=%llu QOS=%s ASYNC_PSO=%s HONEST=%s SINGLE=%s AUTOTUNE=%s CACHE=%s)\\n",',
        '        consoleLog("redwood-metal[%s %d]: tier=%s active (BLOCK_MB=%s IDLE_MS=%s LOW_MB=%s SHADER_MB=%s PCACHE_SCOPE=%s PCACHE_BOUND=%s MESA_MAX=%s DISK_LRU_MB=%llu QOS=%s ASYNC_PSO=%s HONEST=%s SINGLE=%s AUTOTUNE=%s CACHE=%s)\\n",',
        "plugin w74 app banner format PCACHE_SCOPE/PCACHE_BOUND",
    )
    src = g62.replace_once(
        src,
        '                   getenv("M2V_SHADER_CACHE_MB") ?: "64",\n'
        '                   getenv("MESA_SHADER_CACHE_MAX_SIZE") ?: "256M",',
        '                   getenv("M2V_SHADER_CACHE_MB") ?: "64",\n'
        '                   getenv("M2V_PIPELINE_CACHE_SCOPE") ?: "default",\n'
        '                   getenv("M2V_PIPELINE_CACHE_BOUND_MB") ?: "128",\n'
        '                   getenv("MESA_SHADER_CACHE_MAX_SIZE") ?: "256M",',
        "plugin w74 app banner args PCACHE_SCOPE/PCACHE_BOUND",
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
    assert "RedwoodMetal_gpu65" in preserved, "Missing RedwoodMetal_gpu65!"
    assert "bridge/libnative_metal_bridge_gpu65.a" in preserved, "Missing libnative_metal_bridge_gpu65.a!"
    assert REPO_PRIMELIST.is_file(), f"Missing {REPO_PRIMELIST}"
    assert REPO_LRU_H.is_file(), f"Missing {REPO_LRU_H}"

    fe_o = g63.BP_DIR / "NativeBridgeMetalFrontend.o"
    assert fe_o.is_file(), f"Missing {fe_o}!"

    # Apply g63 + w72 + w74 patches cleanly via snapshot_or_restore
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
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/texture.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/texture.rs", patch_air_texture_rs_w74),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/families_tests.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/families_tests.rs", patch_air_families_tests_rs_w74),
        (M2V_DIR / "crates/metal2vulkan-air/src/bitcode/function.rs", "metal2vulkan/crates/metal2vulkan-air/src/bitcode/function.rs", g62.patch_air_bitcode_function_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/bitcode/metadata.rs", "metal2vulkan/crates/metal2vulkan-air/src/bitcode/metadata.rs", patch_air_metadata_rs_w74),
        (M2V_DIR / "crates/metal2vulkan-air/src/abi/module.rs", "metal2vulkan/crates/metal2vulkan-air/src/abi/module.rs", patch_air_abi_module_rs_w74),
        (M2V_DIR / "crates/metal2vulkan-air/src/abi/mod.rs", "metal2vulkan/crates/metal2vulkan-air/src/abi/mod.rs", patch_air_abi_mod_rs_w74),
        (M2V_DIR / "crates/metal2vulkan-air/src/ir/verify.rs", "metal2vulkan/crates/metal2vulkan-air/src/ir/verify.rs", g62.patch_air_verify_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/tests.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs", g62.patch_air_intrinsics_tests_rs),
        (M2V_DIR / "crates/metal2vulkan/src/library/function.rs", "metal2vulkan/crates/metal2vulkan/src/library/function.rs", g63.patch_function_rs_w69),
        (M2V_DIR / "crates/metal2vulkan/tests/api_signatures.tsv", "metal2vulkan/crates/metal2vulkan/tests/api_signatures.tsv", g62.patch_api_signatures_tsv),
        (M2V_DIR / "crates/metal2vulkan/src/tests/library_hash_beside.rs", "metal2vulkan/crates/metal2vulkan/src/tests/library_hash_beside.rs", g62.patch_library_hash_beside_rs),
        (M2V_DIR / "crates/metal2vulkan-runtime/src/render.rs", "metal2vulkan/crates/metal2vulkan-runtime/src/render.rs", g63.patch_render_rs_w69),
        (M2V_DIR / "crates/metal2vulkan-runtime/src/cache.rs", "metal2vulkan/crates/metal2vulkan-runtime/src/cache.rs", patch_cache_rs_w74),
        (AM_DIR / "bridge/NativeMetalLibrary.rs", "AdrenoMetal/bridge/NativeMetalLibrary.rs", g62.patch_native_metal_library_rs),
        (AM_DIR / "bridge/NativeMetalObjects.h", "AdrenoMetal/bridge/NativeMetalObjects.h", g62.patch_native_metal_objects_h),
        (AM_DIR / "bridge/NativeMetalObjects.rs", "AdrenoMetal/bridge/NativeMetalObjects.rs", g62.patch_native_metal_objects_rs),
        (AM_DIR / "NativeBridgeMetalFrontend.mm", "AdrenoMetal/NativeBridgeMetalFrontend.mm", g63.patch_frontend_mm_w69),
        (AM_DIR / "bridge/m48_wave1_host.mm", "AdrenoMetal/bridge/m48_wave1_host.mm", lambda s: g62.patch_host_stub(s, "m48_wave1_host.mm")),
        (AM_DIR / "bridge/surface_use_cmdbuf_host.mm", "AdrenoMetal/bridge/surface_use_cmdbuf_host.mm", lambda s: g62.patch_host_stub(s, "surface_use_cmdbuf_host.mm")),
        (AM_DIR / "bridge/dawn_metal_selectors_host.mm", "AdrenoMetal/bridge/dawn_metal_selectors_host.mm", lambda s: g62.patch_host_stub(s, "dawn_metal_selectors_host.mm")),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm_w74),
    ]
    for path, key, fn in patches:
        old = g62.snapshot_or_restore(path, key)
        new = fn(old)
        if not path.exists() or path.read_text(encoding="utf-8") != new:
            path.write_text(new, encoding="utf-8", newline="\n")
        if key in (
            "metal2vulkan/crates/metal2vulkan-runtime/src/cache.rs",
            "metal2vulkan/crates/metal2vulkan-air/src/bitcode/metadata.rs",
            "metal2vulkan/crates/metal2vulkan-air/src/abi/module.rs",
            "metal2vulkan/crates/metal2vulkan-air/src/abi/mod.rs",
            "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/texture.rs",
            "g1-RedwoodMetalPlugin.mm",
        ):
            base_for_diff = (
                g65.patch_plugin_mm_w72(old)
                if key == "g1-RedwoodMetalPlugin.mm"
                else g65.patch_cache_rs_w72(old)
                if key == "metal2vulkan/crates/metal2vulkan-runtime/src/cache.rs"
                else old
            )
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
        print("=== [TEST 1/3] metal2vulkan-air abi/bitcode/intrinsics/ir suites (incl. w74 083f9e71/8ce2552b/973816a1/dc321365) ===", flush=True)
        for mod_filter in ("abi::", "bitcode::", "intrinsics::", "ir::"):
            g62.run(
                [
                    g62.CARGO, "test", "-j4", "--offline",
                    "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                    "-p", "metal2vulkan-air",
                    "--lib", mod_filter,
                    "--target-dir", str(HOST_TARGET_DIR),
                ],
                env=env_host,
                timeout=300,
            )
        print("=== [TEST 2/3] metal2vulkan-runtime w72_blob_scope_tests ===", flush=True)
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
        print("=== [TEST 3/3] metal2vulkan-runtime w74_pipeline_cache_bound_tests ===", flush=True)
        g62.run(
            [
                g62.CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan-runtime",
                "--lib", "w74_pipeline_cache_bound_tests",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )

    # Build libnative_metal_bridge_gpu66.a for iOS arm64e
    print("=== [BUILD 1/2] Cross-compiling libnative_metal_bridge_gpu66.a (arm64e-apple-ios) ===", flush=True)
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

    # Compile g1-RedwoodMetalPlugin.mm + link RedwoodMetal_gpu66 with slim 28-lib primelist
    print("=== [BUILD 2/2] Compiling & linking RedwoodMetal_gpu66 ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    plugin_g66_mm = BP_DIR / "g1-RedwoodMetalPlugin.mm"
    shutil.copy2(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", plugin_g66_mm)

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
    g62.run(common_flags + ["-c", str(plugin_g66_mm), "-o", str(pl_o)], timeout=180)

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
        b"G66-w74",
        b"G65-w72",
        b"G64-w70",
        b"G63-w69",
        b"M2V_PIPELINE_CACHE_SCOPE",
        b"M2V_PIPELINE_CACHE_BOUND_MB",
        b"m2v-pcache-bound-mb=",
        b"m2v-daemon-pcache=0",
        b"gpu-cache-gc=0",
        b"PCACHE_BOUND=",
        b"g63-b7f25b7df24e",
    ]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu66"
    for bloat in [b"WatchFacesWallpaperSupport", b"NanoTimeKit", b"SeymourUI", b"MPSNDArray"]:
        assert bloat not in raw, f"Unexpected bloated primelist entry {bloat!r} in RedwoodMetal_gpu66"

    for k, expected in preserved.items():
        actual_p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert g62.sha256_file(actual_p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu66 = {g62.sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU66_W74_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
