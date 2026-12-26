#!/usr/bin/env python3
"""Build RedwoodMetal_gpu63 (Wave-69 Wuthering Waves PSO async compile + shader-module prune + O(log N) lookup + cache sizing).

Root causes fixed (proven by live Wuthering Waves v4.0.1 Client.log + spindump + footprint on Wave-68r4):
  1. `NativeBridgeMetalFrontend.mm`: all 7 async `completionHandler:` pipeline methods ran
     synchronously on the caller's thread (`RenderThread 1`), freezing UE4 `FShaderPipelineCache`
     to 2.9-5.0 FPS for 655.71 s (11 minutes) across 19,799 PSOs while leaving SM8750 cores idle.
     -> Add `NBAsyncPipelinePool`: lazy bounded pthread worker pool (4 MiB stack per thread to
     avoid iOS GCD's 512 KiB stack overflow on deep AIR/NIR lowering, `QOS_CLASS_USER_INITIATED`
     so workers run on Perf+Prime without preempting `RenderThread` pri=47 or `backboardd` pri=63,
     `@autoreleasepool` per job, immediate caller-thread `[d copy]` descriptor snapshots,
     `NATIVE_METAL_ASYNC_PIPELINE_THREADS=4` HeavyGame / `2` AppMedium / `0` Daemon/RenderServer).
  2. `metal2vulkan::library::Library::function`: O(N) linear scan across ~10,000 functions per
     `.metallib` chunk (~40,000 scans on WuWa startup).
     -> Add compact sorted `name_order: Box<[u32]>` index (4 B/function, 0 extra String copies)
     with exact O(log N) binary search preserving `EntryNotFound` / `AmbiguousEntry` semantics.
  3. `metal2vulkan-runtime::render::RenderCompiled`: kept `stages: Vec<Module>` (`vk::ShaderModule`,
     which in Mesa/Turnip retains the full uncompressed SPIR-V bytecode copy) alive for the entire
     lifetime of all 19,799 precompiled PSOs -> `MALLOC_SMALL` ballooned to 2,337 MB (~121 KiB/PSO).
     -> Wrap modules in `Arc<LiveStages>` (`Drop` immediately calls `vkDestroyShaderModule`) and
     prune `self.stages` in `RenderCompiled::finish()` once main `VkPipeline`s finish, retaining
     only the lightweight original `StageSource::Function` descriptor (`mmap`-backed) so rare
     `later` raster/topology variants (`depthClamp`, `lines`, `LINE_LIST`, `POINT_LIST`) rebuild
     transient `vk::ShaderModule`s on demand (kill-switch `M2V_PRUNE_RENDER_SHADER_MODULES=0`).
  4. `g1-RedwoodMetalPlugin.mm`: HeavyGame `M2V_SHADER_CACHE_MB=192` (96 MiB/gen) and default
     384 MiB disk LRU cap evicted WuWa's ~567 MiB m2v cache mid-precompile.
     -> Raise HeavyGame budgets: `M2V_SHADER_CACHE_MB=768`, `REDWOOD_DISK_CACHE_MAX_MB=1024`,
     `MESA_SHADER_CACHE_MAX_SIZE=768M`, `NATIVE_METAL_ASYNC_PIPELINE_THREADS=4`.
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

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_metal_g62_w68 as g62  # noqa: E402

GPU_ROOT = g62.GPU_ROOT
WORK_ROOT = g62.WORK_ROOT
AM_DIR = g62.AM_DIR
M2V_DIR = g62.M2V_DIR
BB_DIR = g62.BB_DIR
OUT_BRIDGE = g62.OUT_BRIDGE
BP_DIR = WORK_ROOT / "build-plugin-g63"
OUT_DIR = g62.OUT_DIR
PRE_DIR = g62.PRE_DIR

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu63"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g63-w69"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu63.a"
OUT_PATCH = OUT_DIR / "g63-w69-wuwa-pso-opt.patch"
TARGET_DIR = g62.TARGET_DIR
HOST_TARGET_DIR = g62.HOST_TARGET_DIR


def patch_function_rs_w69(src: str) -> str:
    src = g62.patch_function_rs(src)

    src = g62.replace_once(
        src,
        """#[derive(Debug, PartialEq, Eq)]
struct LibraryInner {
    bytes: LibraryBytes,
    content_hash: Hash256,
    functions: Vec<FunctionEntry>,
    /// What a metallib says of dynamic libraries; a bare module says nothing.
    dynamic: Dynamic,
}""",
        """/// Build a sorted index into `functions` for O(log N) name lookups (4 B/entry, zero string copy).
fn build_name_order(functions: &[FunctionEntry]) -> Box<[u32]> {
    let mut order: Vec<u32> = (0..functions.len()).map(|i| i as u32).collect();
    order.sort_unstable_by(|&a, &b| {
        functions[a as usize]
            .name
            .as_str()
            .cmp(functions[b as usize].name.as_str())
            .then_with(|| a.cmp(&b))
    });
    order.into_boxed_slice()
}

#[derive(Debug, PartialEq, Eq)]
struct LibraryInner {
    bytes: LibraryBytes,
    content_hash: Hash256,
    functions: Vec<FunctionEntry>,
    /// Indices into `functions` sorted by `FunctionEntry::name` for O(log N) `Library::function`.
    name_order: Box<[u32]>,
    /// What a metallib says of dynamic libraries; a bare module says nothing.
    dynamic: Dynamic,
}""",
        "function.rs w69 LibraryInner name_order",
    )

    src = g62.replace_once(
        src,
        """    pub fn function(&self, name: &str) -> Result<Function, Error> {
        let mut found = (0u32..)
            .zip(&self.0.functions)
            .filter(|(_, f)| f.name == name);
        match (found.next(), found.next()) {
            (Some((index, _)), None) => Ok(Function {
                library: self.clone(),
                index,
            }),
            (Some(_), Some(_)) => Err(Error::InvalidDescriptor(DescriptorError::AmbiguousEntry {
                requested: DiagName::new(name),
            })),
            (None, _) => Err(self.not_found(DiagName::new(name))),
        }
    }""",
        """    pub fn function(&self, name: &str) -> Result<Function, Error> {
        let order = &self.0.name_order;
        let funcs = &self.0.functions;
        match order.binary_search_by(|&idx| funcs[idx as usize].name.as_str().cmp(name)) {
            Ok(pos) => {
                let dup_left = pos > 0 && funcs[order[pos - 1] as usize].name == name;
                let dup_right =
                    pos + 1 < order.len() && funcs[order[pos + 1] as usize].name == name;
                if dup_left || dup_right {
                    return Err(Error::InvalidDescriptor(DescriptorError::AmbiguousEntry {
                        requested: DiagName::new(name),
                    }));
                }
                Ok(Function {
                    library: self.clone(),
                    index: order[pos],
                })
            }
            Err(_) => Err(self.not_found(DiagName::new(name))),
        }
    }""",
        "function.rs w69 binary_search Library::function",
    )

    src = g62.replace_once(
        src,
        """    Ok(Library(Arc::new(LibraryInner {
        bytes: storage,
        content_hash: whole.unwrap_or_else(|| container::sha256(bytes)),
        functions,
        dynamic,
    })))""",
        """    let name_order = build_name_order(&functions);
    Ok(Library(Arc::new(LibraryInner {
        bytes: storage,
        content_hash: whole.unwrap_or_else(|| container::sha256(bytes)),
        functions,
        name_order,
        dynamic,
    })))""",
        "function.rs w69 from_metallib name_order",
    )

    src = g62.replace_once(
        src,
        """    Ok(Library(Arc::new(LibraryInner {
        bytes: storage,
        content_hash: hash,
        functions,
        dynamic: Dynamic::none(),
    })))""",
        """    let name_order = build_name_order(&functions);
    Ok(Library(Arc::new(LibraryInner {
        bytes: storage,
        content_hash: hash,
        functions,
        name_order,
        dynamic: Dynamic::none(),
    })))""",
        "function.rs w69 from_module name_order",
    )

    test_add = """
#[cfg(test)]
mod w69_name_index_tests {
    use super::*;

    fn dummy_entry(name: &str) -> FunctionEntry {
        FunctionEntry {
            name: name.to_string(),
            stage: FunctionStage::Vertex,
            air_hash: Hash256::from([0u8; 32]),
            constants: Vec::new(),
            bitcode: 0..0,
            source: EntrySource::Module { index: 0 },
        }
    }

    #[test]
    fn sorted_name_order_handles_hit_miss_and_ambiguity() {
        let functions = vec![
            dummy_entry("z_frag"),
            dummy_entry("dup_fn"),
            dummy_entry("a_vert"),
            dummy_entry("dup_fn"),
            dummy_entry("mid_kernel"),
        ];
        let name_order = build_name_order(&functions);
        let lib = Library(Arc::new(LibraryInner {
            bytes: LibraryBytes::Owned(Box::new([])),
            content_hash: Hash256::from([0u8; 32]),
            functions,
            name_order,
            dynamic: Dynamic::none(),
        }));

        assert_eq!(lib.function("a_vert").expect("hit a_vert").index(), 2);
        assert_eq!(lib.function("mid_kernel").expect("hit mid_kernel").index(), 4);
        assert_eq!(lib.function("z_frag").expect("hit z_frag").index(), 0);
        assert!(matches!(
            lib.function("dup_fn"),
            Err(Error::InvalidDescriptor(DescriptorError::AmbiguousEntry { .. }))
        ));
        assert!(matches!(
            lib.function("missing_fn"),
            Err(Error::InvalidDescriptor(DescriptorError::EntryNotFound { .. }))
        ));
    }
}
"""
    if "mod w69_name_index_tests" not in src:
        src = src + test_add
    return src


def patch_render_rs_w69(src: str) -> str:
    src = g62.replace_once(
        src,
        """pub(crate) struct RenderCompiled {
    core: Arc<Core>,
    /// Each stage's module (its specialization constants fixed), entry point and stage.
    stages: Vec<Module>,""",
        """/// Live Vulkan shader modules shared across concurrent `vkCreateGraphicsPipelines` calls;
/// destroying `LiveStages` immediately frees Turnip's uncompressed `vk_shader_module` SPIR-V
/// copies once no pipeline creation is referencing them.
struct LiveStages {
    core: Arc<Core>,
    modules: Vec<Module>,
}

impl Drop for LiveStages {
    fn drop(&mut self) {
        for stage in &self.modules {
            // SAFETY: `LiveStages` only drops after every `Arc<LiveStages>` held by
            // `vkCreateGraphicsPipelines` returns; Vulkan permits destroying `VkShaderModule`
            // immediately after pipeline creation while the `VkPipeline` remains live.
            unsafe { self.core.device.destroy_shader_module(stage.module, None) };
        }
    }
}

fn parse_prune_shader_modules(val: Option<&str>) -> bool {
    let Some(s) = val.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    !matches!(s.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no")
}

fn prune_render_shader_modules_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        let env_val = std::env::var("M2V_PRUNE_RENDER_SHADER_MODULES").ok();
        parse_prune_shader_modules(env_val.as_deref())
    })
}

fn descriptor_is_reconstructible(descriptor: &RenderPipelineDescriptor) -> bool {
    let is_fn = |s: &StageSource| matches!(s, StageSource::Function(_));
    is_fn(&descriptor.vertex) && descriptor.fragment.as_ref().map_or(true, is_fn)
}

fn build_stage_modules(
    core: &Arc<Core>,
    pipeline: &RenderPipeline,
    samples: u32,
) -> Result<(LiveStages, Vec<PrecisionNote>), Error> {
    let mut live = LiveStages {
        core: Arc::clone(core),
        modules: Vec::with_capacity(pipeline.stages.len()),
    };
    let mut notes = Vec::new();
    for stage in &pipeline.stages {
        let mut values = Vec::new();
        for constant in &stage.specialization.constants {
            let value: u32 = match (constant.key, constant.size) {
                (SpecKey::SampleCount, 4) => samples,
                (SpecKey::AmplificationCount, 4) => 1,
                _ => {
                    return Err(Error::Unsupported(Gap::RenderPipeline {
                        kind: RenderPipelineKind::Specialization,
                    }));
                }
            };
            values.push((constant.id, u64::from(value)));
        }
        // The stage's constants fixed at the content's values, so the driver is handed no
        // specialization, as a kernel's module is.
        let words = specialize(&stage.spirv, &values).map_err(Error::translation)?;
        // The translator's entry points hold no NUL; one that did would name no entry point.
        let Ok(entry) = CString::new(stage.entry_point.as_str()) else {
            return Err(Error::Unsupported(Gap::RenderPipeline {
                kind: RenderPipelineKind::SynthesizedStages,
            }));
        };
        let flags = vk::PipelineShaderStageCreateFlags::from_raw(stage.stage_flags.as_raw());
        let kind = vk::ShaderStageFlags::from_raw(stage.stage.as_raw());
        let info = vk::ShaderModuleCreateInfo::default().code(&words);
        // SAFETY: the words are the translator's SPIR-V with its constants fixed, valid where
        // the translator's are, for the features device creation enabled.
        let module = unsafe { core.device.create_shader_module(&info, None) }.map_err(|result| {
            Error::Vulkan {
                call: "vkCreateShaderModule",
                result,
            }
        })?;
        live.modules.push(Module {
            module,
            entry,
            stage: kind,
            flags,
            subgroup_size: stage.required_subgroup_size,
        });
        notes.extend(stage.precision_notes.iter().copied());
    }
    Ok((live, notes))
}

pub(crate) struct RenderCompiled {
    core: Arc<Core>,
    /// Each stage's live shader module while main pipelines are being built; pruned after
    /// `finish()` when `rebuild` is present so Turnip's uncompressed `vk_shader_module` SPIR-V
    /// copies do not stay resident across tens of thousands of precompiled PSOs.
    stages: Mutex<Option<Arc<LiveStages>>>,
    /// Lightweight original descriptor + content digest (`StageSource::Function` only) used to
    /// materialize transient `vk::ShaderModule`s if a rare `later` variant is ever drawn after
    /// `stages` was pruned.
    rebuild: Option<Box<(RenderPipelineDescriptor, Hash256)>>,""",
        "render.rs w69 LiveStages + RenderCompiled fields",
    )

    src = g62.replace_once(
        src,
        """                let compiled = RenderCompiled::of(core, &lowered, &budget)?;""",
        """                let compiled = RenderCompiled::of(core, descriptor, content, &lowered, &budget)?;""",
        "render.rs w69 pass descriptor + content to RenderCompiled::of",
    )

    src = g62.replace_once(
        src,
        """    fn of(
        core: &Arc<Core>,
        lowered: &RenderPipelineDescriptor,
        budget: &Budget,
    ) -> Result<RenderCompiled, Error> {""",
        """    fn of(
        core: &Arc<Core>,
        original: &RenderPipelineDescriptor,
        content: &Hash256,
        lowered: &RenderPipelineDescriptor,
        budget: &Budget,
    ) -> Result<RenderCompiled, Error> {""",
        "render.rs w69 RenderCompiled::of signature",
    )

    src = g62.replace_once(
        src,
        """        let samples = lowered.raster_sample_count;
        let mut stages = Vec::new();
        let mut notes: Vec<_> = constexpr_notes(translator.profile(), &constexprs).collect();
        for stage in &pipeline.stages {
            let mut values = Vec::new();
            for constant in &stage.specialization.constants {
                let value: u32 = match (constant.key, constant.size) {
                    (SpecKey::SampleCount, 4) => samples,
                    (SpecKey::AmplificationCount, 4) => 1,
                    _ => {
                        release(core, &stages);
                        return Err(Error::Unsupported(Gap::RenderPipeline {
                            kind: RenderPipelineKind::Specialization,
                        }));
                    }
                };
                values.push((constant.id, u64::from(value)));
            }
            // The stage's constants fixed at the content's values, so the driver is handed no
            // specialization, as a kernel's module is.
            let words = match specialize(&stage.spirv, &values) {
                Ok(words) => words,
                Err(error) => {
                    release(core, &stages);
                    return Err(Error::translation(error));
                }
            };
            // The translator's entry points hold no NUL; one that did would name no entry point.
            let Ok(entry) = CString::new(stage.entry_point.as_str()) else {
                release(core, &stages);
                return Err(Error::Unsupported(Gap::RenderPipeline {
                    kind: RenderPipelineKind::SynthesizedStages,
                }));
            };
            let flags = vk::PipelineShaderStageCreateFlags::from_raw(stage.stage_flags.as_raw());
            let kind = vk::ShaderStageFlags::from_raw(stage.stage.as_raw());
            let info = vk::ShaderModuleCreateInfo::default().code(&words);
            // SAFETY: the words are the translator's SPIR-V with its constants fixed, valid where
            // the translator's are, for the features device creation enabled.
            let module = match unsafe { core.device.create_shader_module(&info, None) } {
                Ok(module) => module,
                Err(result) => {
                    release(core, &stages);
                    return Err(Error::Vulkan {
                        call: "vkCreateShaderModule",
                        result,
                    });
                }
            };
            stages.push(Module {
                module,
                entry,
                stage: kind,
                flags,
                subgroup_size: stage.required_subgroup_size,
            });
            notes.extend(stage.precision_notes.iter().copied());
        }
        notes.sort_unstable();
        notes.dedup();
        core.counters.rise(Gauge::RenderContents);
        // A state whose fragment function reaches an imageblock is not made (`unbuilt`), so its
        // sample is its colors alone.
        let colors = (lowered.color_attachments).map(|color| color.map(|c| c.pixel_format));
        let imageblock_sample = metal2vulkan::metal::format::imageblock_sample_length(&colors);
        // A descriptor that names the line or the point class (`inputPrimitiveTopology`) gives
        // that class's key: its `VkPipeline` is a main one too, made as the primary class's is.
        let named = match (draws.patches, lowered.input_primitive_topology) {
            (false, PrimitiveTopologyClass::Line) => Some(vk::PrimitiveTopology::LINE_LIST),
            (false, PrimitiveTopologyClass::Point) => Some(vk::PrimitiveTopology::POINT_LIST),
            _ => None,
        };
        Ok(RenderCompiled {
            core: Arc::clone(core),
            stages,""",
        """        let samples = lowered.raster_sample_count;
        let (live_stages, stage_notes) = build_stage_modules(core, &pipeline, samples)?;
        let mut notes: Vec<_> = constexpr_notes(translator.profile(), &constexprs).collect();
        notes.extend(stage_notes);
        notes.sort_unstable();
        notes.dedup();
        core.counters.rise(Gauge::RenderContents);
        // A state whose fragment function reaches an imageblock is not made (`unbuilt`), so its
        // sample is its colors alone.
        let colors = (lowered.color_attachments).map(|color| color.map(|c| c.pixel_format));
        let imageblock_sample = metal2vulkan::metal::format::imageblock_sample_length(&colors);
        // A descriptor that names the line or the point class (`inputPrimitiveTopology`) gives
        // that class's key: its `VkPipeline` is a main one too, made as the primary class's is.
        let named = match (draws.patches, lowered.input_primitive_topology) {
            (false, PrimitiveTopologyClass::Line) => Some(vk::PrimitiveTopology::LINE_LIST),
            (false, PrimitiveTopologyClass::Point) => Some(vk::PrimitiveTopology::POINT_LIST),
            _ => None,
        };
        let rebuild = descriptor_is_reconstructible(original)
            .then(|| Box::new((original.clone(), *content)));
        Ok(RenderCompiled {
            core: Arc::clone(core),
            stages: Mutex::new(Some(Arc::new(live_stages))),
            rebuild,""",
        "render.rs w69 RenderCompiled::of uses build_stage_modules + rebuild",
    )

    src = g62.replace_once(
        src,
        """        match failed {
            Some(error) => {
                self.core.counters.finish_failed();
                Err(error)
            }
            None => Ok(()),
        }
    }""",
        """        match failed {
            Some(error) => {
                self.core.counters.finish_failed();
                Err(error)
            }
            None => {
                if self.rebuild.is_some()
                    && prune_render_shader_modules_enabled()
                    && self.primary.get().is_some()
                    && self.named.as_ref().map_or(true, |(_, m)| m.get().is_some())
                {
                    let pruned = lock(&self.stages).take();
                    drop(pruned);
                }
                Ok(())
            }
        }
    }

    fn rebuild_stages(&self) -> Result<Arc<LiveStages>, Error> {
        let Some(rebuild) = &self.rebuild else {
            return Err(Error::Vulkan {
                call: "vkCreateShaderModule",
                result: vk::Result::ERROR_OUT_OF_HOST_MEMORY,
            });
        };
        let (descriptor, content) = rebuild.as_ref();
        let core = &self.core;
        let budget = Budget::standard();
        let lowered = match recorded(core, descriptor, content) {
            Some(lowered) => lowered,
            None => {
                let entries = &core.entries;
                let keys = translating(core, || {
                    (core.translator).render_variant_key(
                        descriptor,
                        &VariantKey::new(),
                        &budget,
                        entries,
                    )
                })
                .map_err(Error::translation)?;
                let lowered = lower_stages(core, descriptor, &keys, &budget, entries);
                core.note_entries();
                let (lowered, lowerings) = lowered?;
                cache::keep_record(core, content, &lowerings);
                lowered
            }
        };
        let pipeline = translating(core, || {
            core.translator.compile_render_pipeline(&lowered, &budget)
        })
        .map_err(Error::translation)?;
        let (live, _notes) = build_stage_modules(core, &pipeline, self.samples)?;
        Ok(Arc::new(live))
    }""",
        "render.rs w69 finish() prune + rebuild_stages()",
    )

    src = g62.replace_once(
        src,
        """        // A stage at the subgroup size the translator pins, as a kernel's is: one it pins none for
        // runs at the device's own size.
        let mut subgroups = subgroup_sizes(&self.stages);
        let stages = stage_infos(&self.stages, &mut subgroups);""",
        """        // A stage at the subgroup size the translator pins, as a kernel's is: one it pins none for
        // runs at the device's own size. Keep `live` alive across `vkCreateGraphicsPipelines`;
        // if pruned after `finish()`, lazily materialize transient modules and drop them on return.
        let live = {
            let guard = lock(&self.stages);
            guard.clone()
        };
        let live = match live {
            Some(live) => live,
            None => self.rebuild_stages()?,
        };
        let mut subgroups = subgroup_sizes(&live.modules);
        let stages = stage_infos(&live.modules, &mut subgroups);""",
        "render.rs w69 make() uses Arc<LiveStages>",
    )

    src = g62.replace_once(
        src,
        """/// Gives `stages`' modules to the reaper: a creation that failed after making them.
fn release(core: &Core, stages: &[Module]) {
    for stage in stages {
        core.reaper
            .give(Job::Free(Free::ShaderModule(stage.module)));
    }
}""",
        """/// Gives `stages`' modules to the reaper (unused after Wave-69 RAII `LiveStages`).
#[allow(dead_code)]
fn release(core: &Core, stages: &[Module]) {
    for stage in stages {
        core.reaper
            .give(Job::Free(Free::ShaderModule(stage.module)));
    }
}""",
        "render.rs w69 allow(dead_code) on release()",
    )

    src = g62.replace_once(
        src,
        """        for pipeline in (self.primary.get().into_iter()).chain(named).chain(later) {
            (self.core.reaper).give(Job::Free(Free::Pipeline(pipeline)));
        }
        release(&self.core, &self.stages);
    }
}""",
        """        for pipeline in (self.primary.get().into_iter()).chain(named).chain(later) {
            (self.core.reaper).give(Job::Free(Free::Pipeline(pipeline)));
        }
        // Any remaining unpruned `LiveStages` inside `self.stages` frees its `vk::ShaderModule`s
        // automatically on drop (zero double-free when already pruned in `finish()`).
    }
}""",
        "render.rs w69 Drop for RenderCompiled",
    )

    unit_test = """
#[cfg(test)]
mod w69_shader_module_prune_tests {
    use super::parse_prune_shader_modules;

    #[test]
    fn prune_shader_modules_env_defaults_on_with_kill_switch() {
        assert!(parse_prune_shader_modules(None));
        assert!(parse_prune_shader_modules(Some("")));
        assert!(parse_prune_shader_modules(Some("1")));
        assert!(parse_prune_shader_modules(Some("true")));
        assert!(!parse_prune_shader_modules(Some("0")));
        assert!(!parse_prune_shader_modules(Some("false")));
        assert!(!parse_prune_shader_modules(Some("off")));
        assert!(!parse_prune_shader_modules(Some("no")));
    }
}
"""
    if "mod w69_shader_module_prune_tests" not in src:
        src = src + unit_test
    return src


def patch_frontend_mm_w69(src: str) -> str:
    src = g62.patch_frontend_mm(src)

    pool_code = """
// Wave-69 (G63): Bounded multi-core async pipeline compiler pool.
// Dedicated pthreads with 4 MiB stack (immune to iOS GCD's 512 KiB stack limit during deep
// AIR/SPIR-V/NIR lowering) and QOS_CLASS_USER_INITIATED (pri=37: runs cleanly across Perf+Prime
// without preempting RenderThread pri=47 or backboardd pri=63). Each job runs inside an
// @autoreleasepool with caller-thread `[d copy]` descriptor snapshots so mutating a reused
// MTLRenderPipelineDescriptor/MTLComputePipelineDescriptor (as UE4 FShaderPipelineCache does)
// never races with background compilation.
// Controlled by NATIVE_METAL_ASYNC_PIPELINE_THREADS (0=sync, 1..6=workers; default 0 if unset).
namespace {
struct NBAsyncPipelinePool {
 std::mutex mu;
 std::condition_variable cv;
 std::deque<void *> queue;
 bool started=false;
 unsigned workers=0;

 static unsigned configuredWorkers() {
  const char *env=getenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS");
  if(!env || !env[0])return 0;
  char *end=nullptr;
  long n=strtol(env,&end,10);
  if(end==env || n<=0)return 0;
  if(n>6)n=6;
  return static_cast<unsigned>(n);
 }

 struct WorkerArg {
  NBAsyncPipelinePool *pool;
  unsigned idx;
 };

 static void *workerMain(void *raw) {
  auto *arg=static_cast<WorkerArg *>(raw);
  NBAsyncPipelinePool *pool=arg->pool;
  const unsigned idx=arg->idx;
  delete arg;
  char name[24];
  snprintf(name,sizeof name,"nmb-pso-%u",idx);
#if defined(__APPLE__)
  pthread_setname_np(name);
#endif
  for(;;) {
   void *rawJob=nullptr;
   {
    std::unique_lock<std::mutex> lk(pool->mu);
    pool->cv.wait(lk,[&]{return !pool->queue.empty();});
    rawJob=pool->queue.front();
    pool->queue.pop_front();
   }
   @autoreleasepool {
    void (^job)(void)=(__bridge_transfer void (^)(void))rawJob;
    if(job)job();
   }
  }
  return nullptr;
 }

 bool enqueue(void (^job)(void)) {
  if(!job)return true;
  const unsigned want=configuredWorkers();
  if(want==0)return false;
  std::unique_lock<std::mutex> lk(mu);
  if(!started) {
   started=true;
   pthread_attr_t attr;
   pthread_attr_init(&attr);
   pthread_attr_setdetachstate(&attr,PTHREAD_CREATE_DETACHED);
   pthread_attr_setstacksize(&attr,4u<<20);
#if defined(__APPLE__)
   pthread_attr_set_qos_class_np(&attr,QOS_CLASS_USER_INITIATED,0);
#endif
   for(unsigned i=0;i<want;++i) {
    auto *arg=new WorkerArg{this,i};
    pthread_t th=nullptr;
    if(pthread_create(&th,&attr,workerMain,arg)==0) {
     ++workers;
    } else {
     delete arg;
    }
   }
   pthread_attr_destroy(&attr);
  }
  if(workers==0)return false;
  void *retained=(__bridge_retained void *)[job copy];
  queue.push_back(retained);
  lk.unlock();
  cv.notify_one();
  return true;
 }
};

static NBAsyncPipelinePool &nbAsyncPipelinePool() {
 static NBAsyncPipelinePool *pool=new NBAsyncPipelinePool();
 return *pool;
}

static void nbRunAsyncPipeline(void (^job)(void)) {
 if(!nbAsyncPipelinePool().enqueue(job)) {
  @autoreleasepool {
   if(job)job();
  }
 }
}
} // namespace

// iPadOS 27's QuartzCore builds its backdrop compute pipelines (Liquid Glass luma, backdrop capture) with this short form: unanswered, the"""

    src = g62.replace_once(
        src,
        """// iPadOS 27's QuartzCore builds its backdrop compute pipelines (Liquid Glass luma, backdrop capture) with this short form: unanswered, the""",
        pool_code,
        "NativeBridgeMetalFrontend.mm w69 insert NBAsyncPipelinePool",
    )

    src = g62.replace_once(
        src,
        """- (void)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d completionHandler:(void (^)(id<MTLComputePipelineState>,NSError *))handler {
 NSError *error=nil;
 id<MTLComputePipelineState> state=[(id<MTLDevice>)self newComputePipelineStateWithDescriptor:d options:MTLPipelineOptionNone reflection:nil error:&error];
 if(handler)handler(state,error);
}
- (id<MTLComputePipelineState>)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d error:(NSError **)error {
 return [(id<MTLDevice>)self newComputePipelineStateWithDescriptor:d options:MTLPipelineOptionNone reflection:nil error:error];
}
- (void)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d options:(MTLPipelineOption)options
                            completionHandler:(MTLNewComputePipelineStateWithReflectionCompletionHandler)handler {
 NSError *error=nil;MTLComputePipelineReflection *reflection=nil;
 id<MTLComputePipelineState> state=[(id<MTLDevice>)self newComputePipelineStateWithDescriptor:d options:options reflection:&reflection error:&error];
 handler(state,reflection,error);
}""",
        """- (void)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d completionHandler:(void (^)(id<MTLComputePipelineState>,NSError *))handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 MTLComputePipelineDescriptor *snap=[d copy];
 void (^cb)(id<MTLComputePipelineState>,NSError *)=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;
  id<MTLComputePipelineState> state=[dev newComputePipelineStateWithDescriptor:snap options:MTLPipelineOptionNone reflection:nil error:&error];
  if(cb)cb(state,error);
 });
}
- (id<MTLComputePipelineState>)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d error:(NSError **)error {
 return [(id<MTLDevice>)self newComputePipelineStateWithDescriptor:d options:MTLPipelineOptionNone reflection:nil error:error];
}
- (void)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d options:(MTLPipelineOption)options
                            completionHandler:(MTLNewComputePipelineStateWithReflectionCompletionHandler)handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 MTLComputePipelineDescriptor *snap=[d copy];
 MTLNewComputePipelineStateWithReflectionCompletionHandler cb=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;MTLComputePipelineReflection *reflection=nil;
  id<MTLComputePipelineState> state=[dev newComputePipelineStateWithDescriptor:snap options:options reflection:&reflection error:&error];
  if(cb)cb(state,reflection,error);
 });
}""",
        "NativeBridgeMetalFrontend.mm w69 async compute descriptor methods",
    )

    src = g62.replace_once(
        src,
        """- (void)newRenderPipelineStateWithTileDescriptor:(MTLTileRenderPipelineDescriptor *)d options:(MTLPipelineOption)options
                               completionHandler:(MTLNewRenderPipelineStateWithReflectionCompletionHandler)handler {
 NSError *error=nil;MTLRenderPipelineReflection *reflection=nil;
 id<MTLRenderPipelineState> state=[(id<MTLDevice>)self newRenderPipelineStateWithTileDescriptor:d options:options reflection:&reflection error:&error];
 handler(state,reflection,error);
}
- (void)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d completionHandler:(MTLNewRenderPipelineStateCompletionHandler)handler {
 NSError *error=nil;id<MTLRenderPipelineState> state=[(id<MTLDevice>)self newRenderPipelineStateWithDescriptor:d error:&error];
 handler(state,error);
}
- (void)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d options:(MTLPipelineOption)options
                           completionHandler:(MTLNewRenderPipelineStateWithReflectionCompletionHandler)handler {
 NSError *error=nil;MTLRenderPipelineReflection *reflection=nil;
 id<MTLRenderPipelineState> state=[(id<MTLDevice>)self newRenderPipelineStateWithDescriptor:d options:options reflection:&reflection error:&error];
 handler(state,reflection,error);
}
- (void)newComputePipelineStateWithFunction:(id<MTLFunction>)function completionHandler:(MTLNewComputePipelineStateCompletionHandler)handler {
 NSError *error=nil;id<MTLComputePipelineState> state=[(id<MTLDevice>)self newComputePipelineStateWithFunction:function error:&error];
 handler(state,error);
}
- (void)newComputePipelineStateWithFunction:(id<MTLFunction>)function options:(MTLPipelineOption)options
                          completionHandler:(MTLNewComputePipelineStateWithReflectionCompletionHandler)handler {
 NSError *error=nil;MTLComputePipelineReflection *reflection=nil;
 id<MTLComputePipelineState> state=[(id<MTLDevice>)self newComputePipelineStateWithFunction:function options:options reflection:&reflection error:&error];
 handler(state,reflection,error);
}""",
        """- (void)newRenderPipelineStateWithTileDescriptor:(MTLTileRenderPipelineDescriptor *)d options:(MTLPipelineOption)options
                               completionHandler:(MTLNewRenderPipelineStateWithReflectionCompletionHandler)handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 MTLTileRenderPipelineDescriptor *snap=[d copy];
 MTLNewRenderPipelineStateWithReflectionCompletionHandler cb=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;MTLRenderPipelineReflection *reflection=nil;
  id<MTLRenderPipelineState> state=[dev newRenderPipelineStateWithTileDescriptor:snap options:options reflection:&reflection error:&error];
  if(cb)cb(state,reflection,error);
 });
}
- (void)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d completionHandler:(MTLNewRenderPipelineStateCompletionHandler)handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 MTLRenderPipelineDescriptor *snap=[d copy];
 MTLNewRenderPipelineStateCompletionHandler cb=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;
  id<MTLRenderPipelineState> state=[dev newRenderPipelineStateWithDescriptor:snap error:&error];
  if(cb)cb(state,error);
 });
}
- (void)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d options:(MTLPipelineOption)options
                           completionHandler:(MTLNewRenderPipelineStateWithReflectionCompletionHandler)handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 MTLRenderPipelineDescriptor *snap=[d copy];
 MTLNewRenderPipelineStateWithReflectionCompletionHandler cb=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;MTLRenderPipelineReflection *reflection=nil;
  id<MTLRenderPipelineState> state=[dev newRenderPipelineStateWithDescriptor:snap options:options reflection:&reflection error:&error];
  if(cb)cb(state,reflection,error);
 });
}
- (void)newComputePipelineStateWithFunction:(id<MTLFunction>)function completionHandler:(MTLNewComputePipelineStateCompletionHandler)handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 id<MTLFunction> fn=function;
 MTLNewComputePipelineStateCompletionHandler cb=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;
  id<MTLComputePipelineState> state=[dev newComputePipelineStateWithFunction:fn error:&error];
  if(cb)cb(state,error);
 });
}
- (void)newComputePipelineStateWithFunction:(id<MTLFunction>)function options:(MTLPipelineOption)options
                          completionHandler:(MTLNewComputePipelineStateWithReflectionCompletionHandler)handler {
 id<MTLDevice> dev=(id<MTLDevice>)self;
 id<MTLFunction> fn=function;
 MTLNewComputePipelineStateWithReflectionCompletionHandler cb=[handler copy];
 nbRunAsyncPipeline(^{
  NSError *error=nil;MTLComputePipelineReflection *reflection=nil;
  id<MTLComputePipelineState> state=[dev newComputePipelineStateWithFunction:fn options:options reflection:&reflection error:&error];
  if(cb)cb(state,reflection,error);
 });
}""",
        "NativeBridgeMetalFrontend.mm w69 async render/tile/compute methods",
    )
    return src


def patch_plugin_mm_w69(src: str) -> str:
    src = g62.patch_plugin_mm(src)
    src = g62.replace_once(src, g62.COMPONENT_ID, COMPONENT_ID, "plugin component ID g63-w69")
    src = g62.replace_once(src, "G60-v86+G62-w68", "G60-v86+G62-w68+G63-w69", "plugin log tag G63-w69")
    src = g62.replace_once(
        src,
        """    if (bootArgValue("m2v-shader-cache-mb=", val, sizeof val)) setenv("M2V_SHADER_CACHE_MB", val, 1);
    else if (isHeavyGame) setenv("M2V_SHADER_CACHE_MB", "192", 0);
    else if (isAppMedium) setenv("M2V_SHADER_CACHE_MB", "96", 0);

    // G5/M5a + G17/v35 (C3): Bounded-LRU persistent disk cache cap (384 MiB shared/heavy,
    // 192 MiB per-sandbox AppMedium; configurable via m2v-disk-cache-mb= or REDWOOD_DISK_CACHE_MAX_MB).
    if (bootArgValue("m2v-disk-cache-mb=", val, sizeof val)) setenv("REDWOOD_DISK_CACHE_MAX_MB", val, 1);
    else if (isAppMedium) setenv("REDWOOD_DISK_CACHE_MAX_MB", "192", 0);
    if (bootArgSet("m2v-disk-lru=0")) setenv("REDWOOD_DISK_LRU", "0", 1);

    // G4/M4a: Elevate metal2vulkan submit/completion/allocator workers to QOS_CLASS_USER_INTERACTIVE
    // for foreground apps/games as well as backboardd (kill-switch: m2v-game-qos=0).
    if (bootArgSet("m2v-game-qos=0")) setenv("REDWOOD_INTERACTIVE_WORKERS", "0", 1);
    else if (isForegroundApp) setenv("REDWOOD_INTERACTIVE_WORKERS", "1", 0);""",
        """    if (bootArgValue("m2v-shader-cache-mb=", val, sizeof val)) setenv("M2V_SHADER_CACHE_MB", val, 1);
    else if (isHeavyGame) setenv("M2V_SHADER_CACHE_MB", "768", 0);
    else if (isAppMedium) setenv("M2V_SHADER_CACHE_MB", "96", 0);

    // G5/M5a + G17/v35 (C3) + G63/w69: Bounded-LRU persistent disk cache cap (1024 MiB HeavyGame
    // to retain 19k+ UE4 PSOs without mid-precompile eviction, 192 MiB AppMedium, 384 MiB Daemon).
    if (bootArgValue("m2v-disk-cache-mb=", val, sizeof val)) setenv("REDWOOD_DISK_CACHE_MAX_MB", val, 1);
    else if (isHeavyGame) setenv("REDWOOD_DISK_CACHE_MAX_MB", "1024", 0);
    else if (isAppMedium) setenv("REDWOOD_DISK_CACHE_MAX_MB", "192", 0);
    if (bootArgSet("m2v-disk-lru=0")) setenv("REDWOOD_DISK_LRU", "0", 1);

    // G4/M4a: Elevate metal2vulkan submit/completion/allocator workers to QOS_CLASS_USER_INTERACTIVE
    // for foreground apps/games as well as backboardd (kill-switch: m2v-game-qos=0).
    if (bootArgSet("m2v-game-qos=0")) setenv("REDWOOD_INTERACTIVE_WORKERS", "0", 1);
    else if (isForegroundApp) setenv("REDWOOD_INTERACTIVE_WORKERS", "1", 0);

    // G63/w69: Bounded multi-core async pipeline compiler pool (4 MiB stack, QOS_USER_INITIATED)
    // so UE4/5 FShaderPipelineCache completionHandler: calls compile concurrently off RenderThread.
    if (bootArgValue("m2v-async-pso=", val, sizeof val)) setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", val, 1);
    else if (isHeavyGame) setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "4", 0);
    else if (isAppMedium) setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "2", 0);
    else setenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS", "0", 0);""",
        "plugin w69 cache caps + async PSO pool",
    )
    src = g62.replace_once(
        src,
        '            const char *mesaCap = (appTier == AppRenderTier::HeavyGame) ? "512M"',
        '            const char *mesaCap = (appTier == AppRenderTier::HeavyGame) ? "768M"',
        "plugin w69 mesa cache 768M for HeavyGame",
    )
    src = g62.replace_once(
        src,
        '        consoleLog("redwood-metal[%s %d]: tier=%s active (BLOCK_MB=%s IDLE_MS=%s LOW_MB=%s SHADER_MB=%s MESA_MAX=%s DISK_LRU_MB=%llu QOS=%s HONEST=%s SINGLE=%s AUTOTUNE=%s CACHE=%s)\\n",\n'
        '                   me, getpid(), tierName, getenv("M2V_BLOCK_MB") ?: "4",\n'
        '                   getenv("METAL2VULKAN_RESERVE_IDLE_MS") ?: "5000",\n'
        '                   getenv("METAL2VULKAN_RESERVE_LOW_WATER_MB") ?: "1",\n'
        '                   getenv("M2V_SHADER_CACHE_MB") ?: "64",\n'
        '                   getenv("MESA_SHADER_CACHE_MAX_SIZE") ?: "256M",\n'
        '                   (unsigned long long)diskLruCapMB,\n'
        '                   getenv("REDWOOD_INTERACTIVE_WORKERS") ?: "0",\n'
        '                   getenv("METAL2VULKAN_HONEST_SAMPLES") ?: "0",\n'
        '                   getenv("NATIVE_METAL_SINGLE_SAMPLE") ?: "1",\n'
        '                   getenv("TU_AUTOTUNE_ALGO") ?: "bw",\n'
        '                   getenv("MESA_SHADER_CACHE_DIR") ?: "");',
        '        consoleLog("redwood-metal[%s %d]: tier=%s active (BLOCK_MB=%s IDLE_MS=%s LOW_MB=%s SHADER_MB=%s MESA_MAX=%s DISK_LRU_MB=%llu QOS=%s ASYNC_PSO=%s HONEST=%s SINGLE=%s AUTOTUNE=%s CACHE=%s)\\n",\n'
        '                   me, getpid(), tierName, getenv("M2V_BLOCK_MB") ?: "4",\n'
        '                   getenv("METAL2VULKAN_RESERVE_IDLE_MS") ?: "5000",\n'
        '                   getenv("METAL2VULKAN_RESERVE_LOW_WATER_MB") ?: "1",\n'
        '                   getenv("M2V_SHADER_CACHE_MB") ?: "64",\n'
        '                   getenv("MESA_SHADER_CACHE_MAX_SIZE") ?: "256M",\n'
        '                   (unsigned long long)diskLruCapMB,\n'
        '                   getenv("REDWOOD_INTERACTIVE_WORKERS") ?: "0",\n'
        '                   getenv("NATIVE_METAL_ASYNC_PIPELINE_THREADS") ?: "0",\n'
        '                   getenv("METAL2VULKAN_HONEST_SAMPLES") ?: "0",\n'
        '                   getenv("NATIVE_METAL_SINGLE_SAMPLE") ?: "1",\n'
        '                   getenv("TU_AUTOTUNE_ALGO") ?: "bw",\n'
        '                   getenv("MESA_SHADER_CACHE_DIR") ?: "");',
        "plugin w69 log ASYNC_PSO",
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
            M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/llvm.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/mod.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/bitcode/function.rs",
            M2V_DIR / "crates/metal2vulkan-air/src/ir/verify.rs",
            M2V_DIR / "crates/metal2vulkan/src/library/function.rs",
            M2V_DIR / "crates/metal2vulkan-runtime/src/render.rs",
        ]
    )
    for p in inputs:
        h.update(p.name.encode("utf-8"))
        h.update(p.read_bytes())
    return "g63-" + h.hexdigest()[:12]


def bridge_env(rid: str, *, for_ios: bool, jobs: int) -> dict[str, str]:
    env = g62.bridge_env(rid, for_ios=for_ios, jobs=jobs)
    env["NMB_COMPONENT_ID"] = COMPONENT_ID
    return env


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
    assert "RedwoodMetal_gpu60" in preserved, "Missing RedwoodMetal_gpu60!"
    assert "RedwoodMetal_gpu62" in preserved, "Missing RedwoodMetal_gpu62!"

    all_diffs: list[str] = []
    patches = [
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/llvm.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/llvm.rs", g62.patch_air_llvm_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/mod.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/mod.rs", g62.patch_air_intrinsics_mod_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/bitcode/function.rs", "metal2vulkan/crates/metal2vulkan-air/src/bitcode/function.rs", g62.patch_air_bitcode_function_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/ir/verify.rs", "metal2vulkan/crates/metal2vulkan-air/src/ir/verify.rs", g62.patch_air_verify_rs),
        (M2V_DIR / "crates/metal2vulkan-air/src/intrinsics/tests.rs", "metal2vulkan/crates/metal2vulkan-air/src/intrinsics/tests.rs", g62.patch_air_intrinsics_tests_rs),
        (M2V_DIR / "crates/metal2vulkan/src/library/function.rs", "metal2vulkan/crates/metal2vulkan/src/library/function.rs", patch_function_rs_w69),
        (M2V_DIR / "crates/metal2vulkan/tests/api_signatures.tsv", "metal2vulkan/crates/metal2vulkan/tests/api_signatures.tsv", g62.patch_api_signatures_tsv),
        (M2V_DIR / "crates/metal2vulkan/src/tests/library_hash_beside.rs", "metal2vulkan/crates/metal2vulkan/src/tests/library_hash_beside.rs", g62.patch_library_hash_beside_rs),
        (M2V_DIR / "crates/metal2vulkan-runtime/src/render.rs", "metal2vulkan/crates/metal2vulkan-runtime/src/render.rs", patch_render_rs_w69),
        (AM_DIR / "bridge/NativeMetalLibrary.rs", "AdrenoMetal/bridge/NativeMetalLibrary.rs", g62.patch_native_metal_library_rs),
        (AM_DIR / "bridge/NativeMetalObjects.h", "AdrenoMetal/bridge/NativeMetalObjects.h", g62.patch_native_metal_objects_h),
        (AM_DIR / "bridge/NativeMetalObjects.rs", "AdrenoMetal/bridge/NativeMetalObjects.rs", g62.patch_native_metal_objects_rs),
        (AM_DIR / "NativeBridgeMetalFrontend.mm", "AdrenoMetal/NativeBridgeMetalFrontend.mm", patch_frontend_mm_w69),
        (AM_DIR / "bridge/m48_wave1_host.mm", "AdrenoMetal/bridge/m48_wave1_host.mm", lambda s: g62.patch_host_stub(s, "m48_wave1_host.mm")),
        (AM_DIR / "bridge/surface_use_cmdbuf_host.mm", "AdrenoMetal/bridge/surface_use_cmdbuf_host.mm", lambda s: g62.patch_host_stub(s, "surface_use_cmdbuf_host.mm")),
        (AM_DIR / "bridge/dawn_metal_selectors_host.mm", "AdrenoMetal/bridge/dawn_metal_selectors_host.mm", lambda s: g62.patch_host_stub(s, "dawn_metal_selectors_host.mm")),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm_w69),
    ]
    for path, key, fn in patches:
        old = g62.snapshot_or_restore(path, key)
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
        print("=== [TEST 1/4] metal2vulkan library zero-copy + O(log N) name index tests ===", flush=True)
        for flt in ("library_hash_beside", "w69_name_index_tests"):
            g62.run(
                [
                    g62.CARGO, "test", "-j4", "--offline",
                    "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                    "-p", "metal2vulkan",
                    "--lib", flt,
                    "--target-dir", str(HOST_TARGET_DIR),
                ],
                env=env_host,
                timeout=300,
            )
        print("=== [TEST 2/4] metal2vulkan-air ABI + intrinsics + bitcode + verify tests ===", flush=True)
        for mod_filter in ("abi::tests", "intrinsics::tests", "bitcode::", "ir::verify_tests"):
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
        print("=== [TEST 3/4] metal2vulkan-runtime render shader-module prune tests ===", flush=True)
        g62.run(
            [
                g62.CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan-runtime",
                "--lib", "w69_shader_module_prune_tests",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )
        print("=== [TEST 4/4] AdrenoMetal bridge unit tests ===", flush=True)
        g62.run(
            [
                g62.CARGO, "test", "-j4", "--offline",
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
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={g62.sha256_file(BRIDGE_A)})", flush=True)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g63.primelist"
    shutil.copy2(g62.PRIMELIST_G60, primelist_path)

    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        g62.CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(g62.RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(g62.RO_GEN_DIR), "-I", str(g62.RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    g62.run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)], timeout=180)
    g62.run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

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
    assert "_redwood_metal_prime_worker_run" in nm_out, f"Missing exported prime worker symbol:\n{nm_out}"
    print("  exported symbol OK: _redwood_metal_prime_worker_run", flush=True)

    raw = OUT_BIN.read_bytes()
    for m in [
        b"G63-w69",
        b"NBMmappedStorage",
        b"UnrealEngine.framework",
        b"NATIVE_METAL_ASYNC_PIPELINE_THREADS",
        b"M2V_PRUNE_RENDER_SHADER_MODULES",
        b"nmb-pso-",
    ]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu63"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert g62.sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"Runtime ID = {rid}", flush=True)
    print(f"SHA256 RedwoodMetal_gpu63 = {g62.sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU63_W69_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
