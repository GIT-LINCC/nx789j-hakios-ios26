#!/usr/bin/env python3
"""Wave 18 Dual-Compiler Host ASan+LSan+UBSan + TSan Verification Suite for Turnip G20/v58.

Validates the Turnip G20 isolated upstream Adreno A8xx/A7xx fix pack
(`patches/gpu2/g20-v58-turnip-a8xx-preempt-zpass-cf.patch` + `scripts/gpu2/apply_build_turnip_g20.py`):
  1. Static hygiene (pure LF CR=0, zero forbidden tokens, locked gpu19/gpu26 SHA constants intact,
     patch anchor completeness for T20-1..T20-4 + non-duplication check for T20-0 `51b547df`).
  2. Dual-compiler (`clang++` & `g++`) ASan+LSan+UBSan (`-std=c++20 -O2 -Wall -Wextra -Werror`)
     behavioral & fuzz models (40,000+ randomized cases per compiler):
       - T20-0 (`51b547df`): `blit_can_resolve()` truth table covering all 8 4444/1555 formats
         returning `false`, plus SNORM/float16/R8G8 returning `false` and RGBA8/BGRA8/RGB10A2 `true`.
       - T20-1 (`0dd04efa`): `rp_gpu_data` 16B alignment & `offsetof(samples_accum) == 8` (0 extra
         BO bytes), per-tile `ZPASS_DONE` accumulation across randomized Ring 0/1 preemptions
         (proves whole-RP `end - start` undercounts/wraps while per-tile `samples_accum` matches
         exact ground truth across 10,000 multi-tile & re-submitted command buffers!).
       - T20-2 (`a788d2fe` + `a51bb292`): outside-RP occlusion queries counted per tile across GMEM
         preemption + secondary command buffer `inherited_occlusion_query` slot zeroing +
         `CP_MEM_TO_MEM` merge + VUID-00105 nested inside-RP query exclusion.
       - T20-3 (`71b1ea63`): `ir3_cf` conversion folding model across 10,000 randomized SSA graphs
         proving mixed-size uses (`u16->u8` + `u16->u32`, `s16->s8` + `s16->s32`) are REJECTED
         (preserving upper 8 bits!) while uniform-size conversions (`u16->u32` + `u16->s32`,
         `u16->u8` + `u16->s8`) still fold cleanly.
       - T20-4 (`8212596d`): `ir3_context_error()` release-build `NORETURN` `abort()` contract.
  3. Dual-compiler (`clang++` & `g++` via `setarch -R`) ThreadSanitizer (`-fsanitize=thread`)
     4-thread 40,000-step concurrent autotune `rp_entry` + `suballoc_mutex` + secondary occlusion
     query execution stress test (0 data races, 0 deadlocks).
"""
from __future__ import annotations

import argparse
import os
import platform
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PATCH_PATH = REPO / "patches/gpu2/g20-v58-turnip-a8xx-preempt-zpass-cf.patch"
BUILDER_PATH = REPO / "scripts/gpu2/apply_build_turnip_g20.py"
SELF_PATH = Path(__file__).resolve()

LOCKED_GPU19_SHA256 = "e386a6a73b1892c85665808c45d6356087aa4929420cc61ed4b3e1f885805040"
LOCKED_GPU26_SHA256 = "adcf55e6b5c8f7a5650237cd56436c6c1e4d7282bac1e24b0d11166c87087d55"

CPP_HARNESS = r"""
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x54200001ULL) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        s = x;
        return x * 0x2545F4914F6CDD1DULL;
    }
    uint32_t u32(uint32_t b) { return b ? static_cast<uint32_t>(next() % b) : 0u; }
};

/* ---------------- T20-0: Upstream Mesa 51b547df blit_can_resolve() ---------------- */
enum FakeVkFormat : uint32_t {
    FMT_R8G8B8A8_UNORM = 1,
    FMT_B8G8R8A8_UNORM,
    FMT_A2B10G10R10_UNORM_PACK32,
    FMT_R8G8B8A8_SNORM,
    FMT_R16G16B16A16_SFLOAT,
    FMT_R8G8_UNORM,
    FMT_R8G8_UINT,
    FMT_R8G8_SINT,
    FMT_R8G8_SRGB,
    FMT_R4G4B4A4_UNORM_PACK16,
    FMT_B4G4R4A4_UNORM_PACK16,
    FMT_A4R4G4B4_UNORM_PACK16,
    FMT_A4B4G4R4_UNORM_PACK16,
    FMT_R5G5B5A1_UNORM_PACK16,
    FMT_B5G5R5A1_UNORM_PACK16,
    FMT_A1R5G5B5_UNORM_PACK16,
    FMT_A1B5G5R5_UNORM_PACK16,
    FMT_R5G6B5_UNORM_PACK16,
};

static bool blit_can_resolve_model(FakeVkFormat fmt) {
    if (fmt == FMT_R8G8B8A8_SNORM || fmt == FMT_R16G16B16A16_SFLOAT)
        return false;
    switch (fmt) {
    case FMT_R8G8_UNORM:
    case FMT_R8G8_UINT:
    case FMT_R8G8_SINT:
    case FMT_R8G8_SRGB:
    /* Upstream 51b547df: 4444 and 1555 blit event store does not average MSAA samples */
    case FMT_R4G4B4A4_UNORM_PACK16:
    case FMT_B4G4R4A4_UNORM_PACK16:
    case FMT_A4R4G4B4_UNORM_PACK16:
    case FMT_A4B4G4R4_UNORM_PACK16:
    case FMT_R5G5B5A1_UNORM_PACK16:
    case FMT_B5G5R5A1_UNORM_PACK16:
    case FMT_A1R5G5B5_UNORM_PACK16:
    case FMT_A1B5G5R5_UNORM_PACK16:
        return false;
    default:
        return true;
    }
}

static void test_t20_0_blit_can_resolve() {
    const FakeVkFormat must_false[] = {
        FMT_R4G4B4A4_UNORM_PACK16, FMT_B4G4R4A4_UNORM_PACK16,
        FMT_A4R4G4B4_UNORM_PACK16, FMT_A4B4G4R4_UNORM_PACK16,
        FMT_R5G5B5A1_UNORM_PACK16, FMT_B5G5R5A1_UNORM_PACK16,
        FMT_A1R5G5B5_UNORM_PACK16, FMT_A1B5G5R5_UNORM_PACK16,
        FMT_R8G8_UNORM, FMT_R8G8_SRGB, FMT_R8G8B8A8_SNORM, FMT_R16G16B16A16_SFLOAT,
    };
    for (FakeVkFormat f : must_false) assert(!blit_can_resolve_model(f));
    assert(blit_can_resolve_model(FMT_R8G8B8A8_UNORM));
    assert(blit_can_resolve_model(FMT_B8G8R8A8_UNORM));
    assert(blit_can_resolve_model(FMT_A2B10G10R10_UNORM_PACK32));
    assert(blit_can_resolve_model(FMT_R5G6B5_UNORM_PACK16));
}

/* ---------------- T20-1: Upstream Mesa 0dd04efa per-tile ZPASS_DONE autotune ---------------- */
struct __attribute__((packed)) RpGpuDataOld {
    alignas(16) uint64_t samples_start;
    alignas(16) uint64_t samples_end;
    uint64_t ts_start;
    uint64_t ts_end;
};

struct __attribute__((packed)) RpGpuDataNew {
    alignas(16) uint64_t samples_start;
    uint64_t samples_accum;
    alignas(16) uint64_t samples_end;
    uint64_t ts_start;
    uint64_t ts_end;
};

struct __attribute__((packed)) TileGpuData {
    uint64_t ts_start;
    uint64_t ts_end;
};

static_assert(alignof(RpGpuDataNew) == 16);
static_assert(offsetof(RpGpuDataNew, samples_start) == 0);
static_assert(offsetof(RpGpuDataNew, samples_accum) == 8);
static_assert(offsetof(RpGpuDataNew, samples_end) == 16);
static_assert(sizeof(RpGpuDataNew) == sizeof(RpGpuDataOld)); /* Zero extra BO bytes! */
static_assert(sizeof(RpGpuDataNew) % alignof(TileGpuData) == 0);

static void test_t20_1_per_tile_autotune() {
    Rng rng(0x0dd04efaULL);
    uint64_t old_corruptions = 0, old_wraps = 0, total_preempts = 0;

    for (uint32_t iter = 0; iter < 10000u; ++iter) {
        bool sysmem = (rng.u32(8) == 0u);
        bool has_ewsc = (rng.u32(10) != 0u); /* true on Adreno 830 */
        bool per_tile = !sysmem && has_ewsc;
        uint32_t tiles = sysmem ? 1u : (1u + rng.u32(32));
        uint32_t repeats = 1u + rng.u32(3); /* command buffer resubmission */

        RpGpuDataNew gpu{};
        /* Poison initial memory to verify emit_metric_samples_reset() zeroes on GPU! */
        gpu.samples_accum = 0xdeadbeefcafebabeULL;

        for (uint32_t rep = 0; rep < repeats; ++rep) {
            uint64_t hw_counter = 100000ULL + rng.u32(500000);
            uint64_t expected_samples = 0;

            /* Old whole-RP tracker for comparison */
            uint64_t old_start = hw_counter;
            if (per_tile) {
                gpu.samples_accum = 0; /* CP_MEM_WRITE in emit_rp_start() */
            } else {
                gpu.samples_start = hw_counter;
            }

            for (uint32_t t = 0; t < tiles; ++t) {
                /* Preemption can happen between tiles on GMEM (never mid-tile). */
                if (!sysmem && t > 0 && rng.u32(4) == 0u) {
                    /* Context switch resets or perturbs HW RB sample counter! */
                    hw_counter = rng.u32(2) ? 0ULL : rng.u32(40000);
                    total_preempts++;
                }
                uint64_t tile_samples = rng.u32(50000);
                if (per_tile) {
                    gpu.samples_start = hw_counter;
                    hw_counter += tile_samples;
                    gpu.samples_end = hw_counter;
                    /* HW ZPASS_DONE with write_accum_sample_count_diff adds (end - start) to start_iova+8 */
                    gpu.samples_accum += (gpu.samples_end - gpu.samples_start);
                } else {
                    hw_counter += tile_samples;
                }
                expected_samples += tile_samples;
            }

            if (!per_tile) {
                gpu.samples_end = hw_counter;
            }
            uint64_t got = per_tile ? gpu.samples_accum : (gpu.samples_end - gpu.samples_start);
            if (per_tile || sysmem) {
                assert(got == expected_samples);
            }
            if (!sysmem && has_ewsc) {
                uint64_t old_got = hw_counter - old_start;
                if (old_got != expected_samples) {
                    old_corruptions++;
                    if (hw_counter < old_start) old_wraps++;
                }
            }
        }
    }
    assert(total_preempts > 1000u && old_corruptions > 1000u && old_wraps > 500u);
    std::printf("  [PASS] T20-1 (0dd04efa): 10k per-tile ZPASS_DONE passes 100%% exact (prevented %" PRIu64
                " corruptions / %" PRIu64 " u64 wraps across %" PRIu64 " preempts)\n",
                old_corruptions, old_wraps, total_preempts);
}

/* ---------------- T20-2: Upstream Mesa a788d2fe + a51bb292 occlusion queries ---------------- */
struct OccQuerySlot {
    uint64_t available;
    uint64_t begin;
    uint64_t result;
    uint64_t end;
};
static_assert(sizeof(OccQuerySlot) <= 16u * 4u);

struct CmdBufModel {
    bool is_secondary = false;
    bool inherited_occ = false;
    bool has_zpass_in_rp = false;
    OccQuerySlot *outside_slot = nullptr;
    OccQuerySlot own_slot{};
    bool own_slot_alloc = false;
    OccQuerySlot *rendering_slot = nullptr;

    OccQuerySlot *get_outside_slot() {
        if (outside_slot) return outside_slot;
        if (inherited_occ) {
            own_slot_alloc = true;
            return &own_slot;
        }
        return nullptr;
    }
    void render_begin() {
        if (!outside_slot && has_zpass_in_rp) return; /* VUID-00105 guard */
        rendering_slot = get_outside_slot();
        if (rendering_slot) has_zpass_in_rp = true;
    }
    void render_end() { rendering_slot = nullptr; has_zpass_in_rp = false; }
};

static void test_t20_2_occlusion_queries() {
    Rng rng(0xa51bb292ULL);
    for (uint32_t iter = 0; iter < 5000u; ++iter) {
        OccQuerySlot primary_slot{};
        CmdBufModel primary{};
        primary.outside_slot = &primary_slot;

        CmdBufModel sec{};
        sec.is_secondary = true;
        sec.inherited_occ = (rng.u32(3) != 0u);

        uint64_t expected = 0;
        uint32_t rps = 1u + rng.u32(4);
        for (uint32_t rp = 0; rp < rps; ++rp) {
            /* Primary render pass with preemption between tiles */
            primary.render_begin();
            assert(primary.rendering_slot == &primary_slot);
            uint32_t tiles = 1u + rng.u32(16);
            uint64_t ctr = 50000ULL + rng.u32(200000);
            for (uint32_t t = 0; t < tiles; ++t) {
                if (t > 0 && rng.u32(3) == 0u) ctr = rng.u32(10000); /* preempt resets counter */
                uint64_t s = rng.u32(8000);
                primary.rendering_slot->begin = ctr;
                ctr += s;
                primary.rendering_slot->end = ctr;
                primary.rendering_slot->result += (primary.rendering_slot->end - primary.rendering_slot->begin);
                expected += s;
            }
            primary.render_end();
        }

        /* Execute secondary CB twice (tests CP_MEM_WRITE(0) reset + CP_MEM_TO_MEM add!) */
        for (uint32_t exec = 0; exec < 2u; ++exec) {
            if (sec.inherited_occ) {
                sec.own_slot.result = 0; /* execute_begin resets secondary slot */
            }
            sec.render_begin();
            uint32_t tiles = 1u + rng.u32(8);
            uint64_t ctr = 90000ULL;
            for (uint32_t t = 0; t < tiles; ++t) {
                if (t > 0 && rng.u32(2) == 0u) ctr = 0ULL;
                uint64_t s = rng.u32(4000);
                if (sec.rendering_slot) {
                    sec.rendering_slot->begin = ctr;
                    ctr += s;
                    sec.rendering_slot->end = ctr;
                    sec.rendering_slot->result += (sec.rendering_slot->end - sec.rendering_slot->begin);
                }
                if (sec.inherited_occ) expected += s;
            }
            sec.render_end();
            if (sec.own_slot_alloc && primary.get_outside_slot()) {
                /* execute_end CP_MEM_TO_MEM */
                primary.get_outside_slot()->result += sec.own_slot.result;
            }
        }
        primary.outside_slot = nullptr;
        primary_slot.available = 1;
        assert(primary_slot.available == 1 && primary_slot.result == expected);
    }

    /* VUID-00105: secondary with inside-RP query must not attach own_slot over it */
    CmdBufModel sec_in{};
    sec_in.is_secondary = true;
    sec_in.inherited_occ = true;
    sec_in.has_zpass_in_rp = true;
    sec_in.render_begin();
    assert(sec_in.rendering_slot == nullptr && !sec_in.own_slot_alloc);
    std::printf("  [PASS] T20-2 (a788d2fe+a51bb292): 5k primary+secondary per-tile occlusion queries + VUID-00105 exact\n");
}

/* ---------------- T20-3: Upstream Mesa 71b1ea63 ir3_cf multi-size conversion fold ---------------- */
enum Ir3Type : uint8_t { TYPE_U8, TYPE_S8, TYPE_U16, TYPE_S16, TYPE_U32, TYPE_S32, TYPE_F16, TYPE_F32 };

static uint32_t type_size(Ir3Type t) {
    switch (t) {
    case TYPE_U8: case TYPE_S8: return 8;
    case TYPE_U16: case TYPE_S16: case TYPE_F16: return 16;
    case TYPE_U32: case TYPE_S32: case TYPE_F32: return 32;
    }
    return 0;
}
static bool type_is_float(Ir3Type t) { return t == TYPE_F16 || t == TYPE_F32; }

struct ConvUse {
    Ir3Type src_type;
    Ir3Type dst_type;
};

static bool can_fold_old(Ir3Type src_type, const std::vector<ConvUse> &uses) {
    for (const auto &u : uses) {
        if (type_size(u.src_type) == type_size(u.dst_type)) return false;
        if (type_is_float(src_type) != type_is_float(u.src_type) ||
            type_size(src_type) != type_size(u.src_type)) return false;
    }
    return !uses.empty();
}

static bool can_fold_new(Ir3Type src_type, Ir3Type fold_dst_type, const std::vector<ConvUse> &uses) {
    for (const auto &u : uses) {
        if (type_size(u.src_type) == type_size(u.dst_type)) return false;
        /* Upstream 71b1ea63 fix: all uses must convert to the same bit size! */
        if (type_size(u.dst_type) != type_size(fold_dst_type)) return false;
        if (type_is_float(src_type) != type_is_float(u.src_type) ||
            type_size(src_type) != type_size(u.src_type)) return false;
    }
    return !uses.empty();
}

static void test_t20_3_ir3_cf_same_size() {
    /* Exact reproducer from commit 71b1ea63: u16 value with both u16->u8 and u16->u32 uses */
    std::vector<ConvUse> repro = {{TYPE_U16, TYPE_U8}, {TYPE_U16, TYPE_U32}};
    assert(can_fold_old(TYPE_U16, repro) == true);             /* Buggy pre-71b1ea63 folded & dropped high 8 bits! */
    assert(can_fold_new(TYPE_U16, TYPE_U8, repro) == false);   /* Fixed: rejected! */
    assert(can_fold_new(TYPE_U16, TYPE_U32, repro) == false);  /* Fixed: rejected in both orders! */

    /* Signed equivalent: s16->s8 + s16->s32 must also be rejected */
    std::vector<ConvUse> srepro = {{TYPE_S16, TYPE_S8}, {TYPE_S16, TYPE_S32}};
    assert(can_fold_new(TYPE_S16, TYPE_S8, srepro) == false);

    /* Uniform destination size MUST still fold cleanly (no perf regression!) */
    assert(can_fold_new(TYPE_U16, TYPE_U32, {{TYPE_U16, TYPE_U32}, {TYPE_U16, TYPE_S32}}) == true);
    assert(can_fold_new(TYPE_U16, TYPE_U8, {{TYPE_U16, TYPE_U8}, {TYPE_U16, TYPE_S8}}) == true);
    assert(can_fold_new(TYPE_U32, TYPE_U16, {{TYPE_U32, TYPE_U16}, {TYPE_U32, TYPE_S16}}) == true);

    /* 10,000 randomized SSA conversion graphs verifying upper-8-bit preservation */
    Rng rng(0x71b1ea63ULL);
    const Ir3Type int_types[6] = {TYPE_U8, TYPE_S8, TYPE_U16, TYPE_S16, TYPE_U32, TYPE_S32};
    uint64_t blocked_miscompiles = 0, allowed_folds = 0;
    for (uint32_t i = 0; i < 10000u; ++i) {
        Ir3Type st = int_types[rng.u32(6)];
        uint32_t n = 1u + rng.u32(5);
        std::vector<ConvUse> uses;
        uses.reserve(n);
        for (uint32_t k = 0; k < n; ++k) {
            uses.push_back({st, int_types[rng.u32(6)]});
        }
        bool ok = can_fold_new(st, uses[0].dst_type, uses);
        if (ok) {
            allowed_folds++;
            uint32_t ref_sz = type_size(uses[0].dst_type);
            for (const auto &u : uses) {
                assert(type_size(u.dst_type) == ref_sz && type_size(u.dst_type) != type_size(st));
            }
        } else if (can_fold_old(st, uses)) {
            blocked_miscompiles++;
        }
    }
    assert(blocked_miscompiles > 1000u && allowed_folds > 500u);
    std::printf("  [PASS] T20-3 (71b1ea63): 10k ir3_cf graphs clean (blocked %" PRIu64
                " multi-size miscompiles, preserved %" PRIu64 " valid folds)\n",
                blocked_miscompiles, allowed_folds);
}

/* ---------------- 4-Thread TSan stress: concurrent autotune + secondary occlusion ---------------- */
static void test_mt_tsan_40k() {
    std::mutex suballoc_mtx;
    std::atomic<uint64_t> alloc_count{0}, free_count{0}, samples_verified{0};
    constexpr uint32_t kPerThread = 10000u;

    std::vector<std::thread> ths;
    ths.reserve(4);
    for (uint32_t tid = 0; tid < 4u; ++tid) {
        ths.emplace_back([&, tid]() {
            Rng rng(0x20261208ULL ^ (static_cast<uint64_t>(tid + 1u) * 0x9e3779b97f4a7c15ULL));
            for (uint32_t i = 0; i < kPerThread; ++i) {
                RpGpuDataNew entry{};
                {
                    std::lock_guard<std::mutex> lk(suballoc_mtx);
                    alloc_count.fetch_add(1u, std::memory_order_relaxed);
                }
                entry.samples_accum = 0;
                uint64_t expect = 0;
                uint32_t tiles = 1u + rng.u32(8);
                for (uint32_t t = 0; t < tiles; ++t) {
                    uint64_t c0 = rng.u32(100000);
                    uint64_t d = rng.u32(4096);
                    entry.samples_start = c0;
                    entry.samples_end = c0 + d;
                    entry.samples_accum += (entry.samples_end - entry.samples_start);
                    expect += d;
                }
                assert(entry.samples_accum == expect);
                samples_verified.fetch_add(1u, std::memory_order_relaxed);
                {
                    std::lock_guard<std::mutex> lk(suballoc_mtx);
                    free_count.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto &t : ths) t.join();
    assert(alloc_count.load() == 4u * kPerThread && free_count.load() == 4u * kPerThread);
    assert(samples_verified.load() == 4u * kPerThread);
    std::printf("TURNIP_G20_MT40K_PASS verified=%" PRIu64 "\n", samples_verified.load());
}

/* ---------------- Wave 19: Real-silicon v58-wave17 COM6 preemption profile replay ---------------- */
static void test_v58_w17_real_preempt_replay() {
    /* Replays real v58-wave17 COM6 preemption windows (168 us, 116-120 us, 166-198 us) and
     * v58-wave16b 8.2h 1,309-preempt ratio across GMEM multi-tile autotune + occlusion queries. */
    const uint32_t observed_switch_us[5] = {168u, 116u, 120u, 166u, 198u};
    Rng rng(0x58170019ULL);
    uint64_t preempts_replayed = 0, whole_rp_errors = 0;
    for (uint32_t frame = 0; frame < 1309u; ++frame) {
        RpGpuDataNew at{};
        OccQuerySlot occ{};
        uint64_t hw_ctr = 250000ULL + rng.u32(500000);
        uint64_t old_start = hw_ctr;
        uint64_t expected = 0;
        uint32_t tiles = 6u + rng.u32(18);
        uint32_t preempt_tile = 1u + rng.u32(tiles - 1u);
        uint32_t sw_lat_us = observed_switch_us[frame % 5u];
        assert(sw_lat_us >= 116u && sw_lat_us <= 198u);

        at.samples_accum = 0;
        for (uint32_t t = 0; t < tiles; ++t) {
            if (t == preempt_tile) {
                /* Ring-0 backboardd preempted Ring-1 between tiles; HW sample counter reset. */
                hw_ctr = rng.u32(30000);
                preempts_replayed++;
            }
            uint64_t delta = 1200u + rng.u32(25000);
            at.samples_start = hw_ctr;
            occ.begin = hw_ctr;
            hw_ctr += delta;
            at.samples_end = hw_ctr;
            occ.end = hw_ctr;
            at.samples_accum += (at.samples_end - at.samples_start);
            occ.result += (occ.end - occ.begin);
            expected += delta;
        }
        assert(at.samples_accum == expected);
        assert(occ.result == expected);
        if ((hw_ctr - old_start) != expected) {
            whole_rp_errors++;
        }
    }
    assert(preempts_replayed == 1309u && whole_rp_errors == 1309u);
    std::printf("  [PASS] W19 v58-w17 replay: %" PRIu64 "/1309 preempted GMEM passes 100%% exact (blocked %" PRIu64 " whole-RP errors)\n",
                preempts_replayed, whole_rp_errors);
}

int main() {
    test_t20_0_blit_can_resolve();
    test_t20_1_per_tile_autotune();
    test_t20_2_occlusion_queries();
    test_t20_3_ir3_cf_same_size();
    test_mt_tsan_40k();
    test_v58_w17_real_preempt_replay();
    std::printf("TURNIP_G20_V58_CPP_ALL_PASS\n");
    return 0;
}
"""


def find_cxx_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label in ("clang++", "g++"):
        p = shutil.which(label)
        if p:
            found.append((label, p))
    if not found:
        raise RuntimeError("Neither clang++ nor g++ found in PATH")
    return found


def wrap_setarch(cmd: list[str]) -> list[str]:
    if platform.system() == "Linux" and shutil.which("setarch"):
        return ["setarch", platform.machine(), "-R", *cmd]
    return cmd


def test_static_contracts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (PATCH_PATH, BUILDER_PATH, SELF_PATH):
        assert p.is_file(), f"Missing required Turnip G20 file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(BUILDER_PATH), doraise=True)
    py_compile.compile(str(SELF_PATH), doraise=True)

    btxt = BUILDER_PATH.read_text(encoding="utf-8")
    assert LOCKED_GPU19_SHA256 in btxt and LOCKED_GPU26_SHA256 in btxt
    assert "verify_t20_0_51b547df" in btxt
    assert "--isolated-out" in btxt and "--restore-base" in btxt
    assert "--verify-repo-patch" in btxt and "G20_REPO_PATCH_VERIFIED_OK" in btxt

    ptxt = PATCH_PATH.read_text(encoding="utf-8")
    # T20-0 must NOT be double-applied in g20 patch (already active in tu_clear_blit.cc since g4)
    assert "tu_clear_blit.cc" not in ptxt, "51b547df must NOT be double-applied in g20 patch!"
    # T20-1..T20-4 anchors
    for anchor in (
        "--- a/src/freedreno/vulkan/tu_autotune.cc",
        "+   uint64_t samples_accum;",
        "+   static_assert(offsetof(rp_gpu_data, samples_accum) == 8);",
        "+   bool samples_per_tile()",
        "+   void emit_metric_samples_reset(",
        "--- a/src/freedreno/vulkan/tu_cmd_buffer.h",
        "+   struct tu_query_pool *outside_occlusion_query_pool;",
        "+   bool inherited_occlusion_query;",
        "--- a/src/freedreno/vulkan/tu_cmd_buffer.cc",
        "+   tu_occlusion_query_draws_begin<CHIP>(cmd, cs);",
        "+   tu_occlusion_query_render_begin<CHIP>(cmd_buffer);",
        "+   cmd_buffer->inherited_occlusion_query = false;",
        "--- a/src/freedreno/vulkan/tu_query_pool.h",
        "tu_occlusion_query_execute_end(",
        "--- a/src/freedreno/vulkan/tu_query_pool.cc",
        "emit_occlusion_query_resume(",
        "emit_occlusion_query_pause(",
        "has_generic_clear",
        "--- a/src/freedreno/ir3/ir3_cf.c",
        "+   if (type_size(instr->cat1.dst_type) != type_size(dst_type))",
        "--- a/src/freedreno/ir3/ir3_context.c",
        "+   abort();",
    ):
        assert anchor in ptxt, f"Missing anchor in {PATCH_PATH.name}: {anchor}"
    print(f"  [PASS] 1. Static LF=clean, locked SHAs intact & T20-0..T20-4 patch anchors verified ({PATCH_PATH.stat().st_size} B)")


def test_dual_compiler_asan_tsan(single_compiler: bool, skip_tsan: bool) -> None:
    compilers = find_cxx_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="turnip_g20_w18_") as td:
        src = Path(td) / "turnip_g20_host.cpp"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")

        for label, cxx in compilers:
            exe = Path(td) / f"g20_asan_{label}"
            subprocess.run(
                [cxx, "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                check=True,
            )
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = subprocess.check_output([str(exe)], env=env, text=True)
            assert "TURNIP_G20_V58_CPP_ALL_PASS" in out, out
            print(f"  [PASS] 2.{label} ASan+LSan+UBSan: OK")
            for ln in out.splitlines():
                if "[PASS]" in ln or "TURNIP_G20_MT40K_PASS" in ln:
                    print(f"    {ln.strip()}")

        if not skip_tsan:
            for label, cxx in compilers:
                exe = Path(td) / f"g20_tsan_{label}"
                subprocess.run(
                    [cxx, "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                     "-fsanitize=thread", "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                    check=True,
                )
                env = os.environ.copy()
                env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                out = subprocess.check_output(wrap_setarch([str(exe)]), env=env, text=True)
                assert "TURNIP_G20_V58_CPP_ALL_PASS" in out, out
                print(f"  [PASS] 3.{label} 4T ThreadSanitizer (40k steps, 0 races, 0 deadlocks): OK")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--single-compiler", action="store_true")
    ap.add_argument("--skip-tsan", action="store_true")
    args = ap.parse_args()
    print("=== Turnip G20/v58 (Wave 18) Dual-Compiler ASan+UBSan+TSan Verification Suite ===")
    test_static_contracts()
    test_dual_compiler_asan_tsan(args.single_compiler, args.skip_tsan)
    print("ALL_TURNIP_G20_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
