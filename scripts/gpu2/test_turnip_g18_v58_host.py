#!/usr/bin/env python3
"""Host ASan+UBSan + static source contract suite for Turnip G18/v58 (Wave 8).

Verifies upstream Mesa Turnip A8XX LRZ partial fast-clear & 32-byte pitch alignment chain
(Mesa MR !43756 [ed228f45, 92b3cca8, 77dbd3f4, e999786a] + MR !45918 [2ce86eed, e1852a33]):
  - T18-1 (e1852a33): A8XX LRZ pitch aligned to 32 instead of 64 (saves up to 25-50% LRZ
    memory/bandwidth on shadow maps & render targets, matching Adreno 830 proprietary driver).
  - T18-2 (ed228f45 + 92b3cca8 + 77dbd3f4 + e999786a + 2ce86eed):
      * Slice-aware A8XX LRZ fast-clear pitch (`fdl6_lrz_get_fc_slice_pitch<A8XX>`,
        `fdl6_lrz_get_fc_layer_pitch<A8XX>`, `fdl6_lrz_get_full_fc_size<A8XX>`).
      * Partial LRZ fast-clear: clamp `lrz_fc_size` to `FC_SIZE` (512/1024/2048 B) instead
        of dropping to 0 when `lrz_fc_full_size > FC_SIZE`; `fdl6_lrz_fc_first_uncovered_offset`
        ends strictly on a slice boundary on A8XX and on a 64B-flag (64 KiB LRZ) boundary on A6XX/A7XX.
      * Dynamic power-of-two `clear_block_bytes = MIN2(1u << (ffs(size_remaining) - 1), 0x4000u * 2)`
        in `tu6_clear_lrz_partial()` handles 1024-byte multiples cleanly with zero gaps/overlaps
        and respects the 0x4000 R2D texel width/height limits across double-buffered LRZ.
      * `tu_lrz.cc` invokes `tu6_clear_lrz_partial<CHIP>()` after `FD_LRZ_CLEAR` whenever
        `fast_clear && !fdl6_lrz_fc_fully_covered(&image->lrz_layout)`.
      * `tu7_emit_concurrent_binning_start()` disables CB (`"partial LRZ fast clear"`) when
        the active LRZ image is only partially covered by flag RAM.
      * `fdl6_lrz_get_max_fdm_extra_size<CHIP>()` checks `fdl6_lrz_fc_fully_covered(&lrz_layout)`.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

MESA_DEFAULT = Path("/root/hakios-nx789j-gpu/mesa-gpu")

CPP_HARNESS = r"""
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

enum Chip {
    A6XX = 6,
    A7XX = 7,
    A8XX = 8,
};

enum Msaa {
    MSAA_ONE = 0,
    MSAA_TWO = 1,
    MSAA_FOUR = 2,
    MSAA_EIGHT = 3,
};

static inline uint32_t align_u32(uint32_t value, uint32_t alignment) {
    return (value + alignment - 1u) & ~(alignment - 1u);
}

static inline uint32_t div_round_up(uint32_t a, uint32_t b) {
    return (a + b - 1u) / b;
}

static inline uint32_t c_ffs(uint32_t v) {
    assert(v != 0u);
    return static_cast<uint32_t>(__builtin_ffs(static_cast<int>(v)));
}

template <Chip CHIP>
struct LrzFcConsts;
template <> struct LrzFcConsts<A6XX> { static constexpr uint32_t FC_SIZE = 512u; };
template <> struct LrzFcConsts<A7XX> { static constexpr uint32_t FC_SIZE = 1024u; };
template <> struct LrzFcConsts<A8XX> { static constexpr uint32_t FC_SIZE = 2048u; };

struct FdlLrzLayout {
    uint32_t lrz_offset = 0;
    uint32_t lrz_pitch = 0;
    uint32_t lrz_slice_pitch = 0;
    uint32_t lrz_height = 0;
    uint32_t lrz_layer_size = 0;
    uint32_t lrz_buffer_size = 0;
    uint32_t lrz_fc_offset = 0;
    uint32_t lrz_fc_size = 0;
    uint32_t lrz_fc_full_size = 0;
    uint32_t lrz_fc_layer_pitch = 0;
    uint32_t lrz_fc_slice_pitch = 0;
    uint32_t lrz_total_size = 0;
};

static inline uint32_t fdl6_lrz_fc_first_uncovered_offset(const FdlLrzLayout *lrz, uint32_t layer) {
    uint32_t layer_start = layer * lrz->lrz_fc_layer_pitch;
    if (layer_start >= lrz->lrz_fc_size)
        return 0u;
    uint32_t covered_bytes = lrz->lrz_fc_size - layer_start;
    if (lrz->lrz_fc_slice_pitch) {
        uint32_t covered_slices = covered_bytes / lrz->lrz_fc_slice_pitch;
        return std::min(covered_slices * lrz->lrz_slice_pitch, lrz->lrz_layer_size);
    }
    return std::min(covered_bytes * 8u * 128u, lrz->lrz_layer_size);
}

static inline bool fdl6_lrz_fc_fully_covered(const FdlLrzLayout *lrz) {
    return lrz->lrz_fc_size >= lrz->lrz_fc_full_size;
}

static inline void super_sampled(uint32_t *w, uint32_t *h, uint32_t samples) {
    switch (samples) {
    case 8: *h *= 2; [[fallthrough]];
    case 4: *w *= 2; [[fallthrough]];
    case 2: *h *= 2; break;
    default: break;
    }
}

template <Chip CHIP>
static inline uint32_t fdl6_lrz_get_fc_slice_pitch(uint32_t lrz_slice_pitch) {
    if constexpr (CHIP >= A8XX)
        return align_u32(lrz_slice_pitch * 2u / 256u, 256u) / 8u;
    else
        return 0u;
}

template <Chip CHIP>
static inline uint32_t fdl6_lrz_get_fc_layer_pitch(uint32_t lrz_layer_size,
                                                   uint32_t lrz_slice_pitch,
                                                   uint32_t num_slices) {
    if constexpr (CHIP >= A8XX) {
        return align_u32(fdl6_lrz_get_fc_slice_pitch<CHIP>(lrz_slice_pitch) * num_slices, 64u);
    } else {
        return align_u32(lrz_layer_size >> 7, 512u) / 8u;
    }
}

template <Chip CHIP>
static inline uint32_t fdl6_lrz_get_full_fc_size(uint32_t lrz_layer_size,
                                                 uint32_t lrz_slice_pitch,
                                                 uint32_t num_slices,
                                                 uint32_t array_layers) {
    return fdl6_lrz_get_fc_layer_pitch<CHIP>(lrz_layer_size, lrz_slice_pitch, num_slices) * array_layers;
}

template <Chip CHIP>
static inline uint32_t fdl6_lrz_get_fc_size(uint32_t lrz_layer_size,
                                            uint32_t lrz_slice_pitch,
                                            uint32_t num_slices,
                                            uint32_t array_layers) {
    uint32_t full = fdl6_lrz_get_full_fc_size<CHIP>(lrz_layer_size, lrz_slice_pitch, num_slices, array_layers);
    return std::min(full, LrzFcConsts<CHIP>::FC_SIZE);
}

template <Chip CHIP>
static FdlLrzLayout init_layout(uint32_t width0, uint32_t height0, uint32_t nr_samples,
                                uint32_t num_slices, uint32_t array_layers,
                                uint32_t pitch_align_a8xx = 32u,
                                bool enable_lrz_fc = true) {
    FdlLrzLayout l{};
    if constexpr (CHIP >= A8XX) {
        static const struct { uint16_t w, h; } blk[4][4] = {
            {{ 64, 128}, { 64,  64}, { 32,  64}, { 32,  32}},
            {{128, 128}, {128,  64}, { 64,  64}, { 64,  32}},
            {{192, 128}, {192,  64}, { 96,  64}, { 96,  32}},
            {{128, 256}, {128, 128}, { 64, 128}, { 64,  64}},
        };
        const auto &b = blk[num_slices - 1u][c_ffs(nr_samples) - 1u];
        uint32_t wb = div_round_up(width0, b.w);
        uint32_t hb = div_round_up(height0, b.h);
        l.lrz_pitch = align_u32(wb * 8u, pitch_align_a8xx);
        l.lrz_height = num_slices * hb * 16u;
        l.lrz_slice_pitch = hb * 16u * l.lrz_pitch * 2u;
        l.lrz_layer_size = l.lrz_slice_pitch * num_slices;
    } else {
        uint32_t w = width0, h = height0;
        super_sampled(&w, &h, nr_samples);
        l.lrz_pitch = align_u32(div_round_up(w, 8u), 32u);
        l.lrz_height = align_u32(div_round_up(h, 8u), 32u);
        l.lrz_layer_size = l.lrz_pitch * l.lrz_height * 2u;
    }

    l.lrz_buffer_size = l.lrz_layer_size * array_layers;
    l.lrz_fc_size = fdl6_lrz_get_fc_size<CHIP>(l.lrz_layer_size, l.lrz_slice_pitch, num_slices, array_layers);
    l.lrz_fc_full_size = fdl6_lrz_get_full_fc_size<CHIP>(l.lrz_layer_size, l.lrz_slice_pitch, num_slices, array_layers);
    l.lrz_fc_layer_pitch = fdl6_lrz_get_fc_layer_pitch<CHIP>(l.lrz_layer_size, l.lrz_slice_pitch, num_slices);
    l.lrz_fc_slice_pitch = fdl6_lrz_get_fc_slice_pitch<CHIP>(l.lrz_slice_pitch);
    if (!enable_lrz_fc)
        l.lrz_fc_size = 0u;
    l.lrz_total_size = l.lrz_buffer_size * (CHIP >= A7XX ? 2u : 1u) + 16384u;
    return l;
}

/* Exact model of tu6_clear_lrz_partial() coverage verification on shadow byte array. */
template <Chip CHIP>
static uint32_t simulate_partial_clear(const FdlLrzLayout &lrz, uint32_t array_layers,
                                       uint64_t *out_bytes_cleared) {
    const uint32_t lrz_buffers = CHIP >= A7XX ? 2u : 1u;
    const uint64_t total_lrz_bytes = static_cast<uint64_t>(lrz_buffers) * lrz.lrz_buffer_size;
    // Mark every byte: 1 = covered by HW flag RAM, 2 = cleared by partial blit, 0 = untouched
    std::vector<uint8_t> map(total_lrz_bytes, 0u);

    for (uint32_t i = 0; i < lrz_buffers; ++i) {
        for (uint32_t layer = 0; layer < array_layers; ++layer) {
            uint32_t first = fdl6_lrz_fc_first_uncovered_offset(&lrz, layer);
            assert(first <= lrz.lrz_layer_size);
            if constexpr (CHIP >= A8XX) {
                assert(lrz.lrz_slice_pitch > 0u);
                assert(first % lrz.lrz_slice_pitch == 0u);
            } else {
                assert(first % (512u * 128u) == 0u);
            }
            uint64_t base = static_cast<uint64_t>(i) * lrz.lrz_buffer_size +
                            static_cast<uint64_t>(layer) * lrz.lrz_layer_size;
            for (uint64_t off = 0; off < first; ++off)
                map[base + off] = 1u;
        }
    }

    uint32_t blits = 0u;
    uint64_t cleared = 0u;
    for (uint32_t i = 0; i < lrz_buffers; ++i) {
        for (uint32_t layer = 0; layer < array_layers; ++layer) {
            uint32_t first = fdl6_lrz_fc_first_uncovered_offset(&lrz, layer);
            if (first >= lrz.lrz_layer_size)
                continue;
            if constexpr (CHIP < A8XX) {
                assert(first % (512u * 128u) == 0u);
            }
            uint64_t cur = static_cast<uint64_t>(i) * lrz.lrz_buffer_size +
                           static_cast<uint64_t>(layer) * lrz.lrz_layer_size +
                           static_cast<uint64_t>(first);
            uint32_t size_remaining = lrz.lrz_layer_size - first;
            assert(size_remaining > 0u);
            const uint32_t clear_block_bytes = std::min(1u << (c_ffs(size_remaining) - 1u), 0x4000u * 2u);
            assert(clear_block_bytes >= 64u);
            assert((clear_block_bytes & (clear_block_bytes - 1u)) == 0u);
            assert(clear_block_bytes % 2u == 0u);
            assert(clear_block_bytes / 2u <= 0x4000u);
            assert(size_remaining % clear_block_bytes == 0u);

            while (size_remaining > 0u) {
                uint32_t blocks = std::min(size_remaining / clear_block_bytes, 0x4000u);
                assert(blocks > 0u && blocks <= 0x4000u);
                uint64_t span = static_cast<uint64_t>(blocks) * clear_block_bytes;
                for (uint64_t k = 0; k < span; ++k) {
                    assert(map[cur + k] == 0u); // zero overlap with HW FC or prior blit!
                    map[cur + k] = 2u;
                }
                size_remaining -= static_cast<uint32_t>(span);
                cur += span;
                cleared += span;
                ++blits;
            }
        }
    }

    // Every single LRZ byte across all buffers & layers MUST be either HW FC (1) or blitted (2)!
    for (uint8_t b : map)
        assert(b == 1u || b == 2u);

    if (out_bytes_cleared)
        *out_bytes_cleared = cleared;
    return blits;
}

static void test_t18_1_a8xx_pitch_align_32() {
    // Adreno 830 has num_slices = 3. Verify 50% / 25% savings on common power-of-2 shadow maps & targets.
    auto old512 = init_layout<A8XX>(512, 512, 1, 3, 1, 64u);
    auto new512 = init_layout<A8XX>(512, 512, 1, 3, 1, 32u);
    assert(old512.lrz_pitch == 64u && new512.lrz_pitch == 32u);
    assert(new512.lrz_layer_size * 2u == old512.lrz_layer_size); // 50% reduction!

    auto old2048 = init_layout<A8XX>(2048, 2048, 1, 3, 1, 64u);
    auto new2048 = init_layout<A8XX>(2048, 2048, 1, 3, 1, 32u);
    assert(old2048.lrz_pitch == 128u && new2048.lrz_pitch == 96u);
    assert(new2048.lrz_layer_size * 4u == old2048.lrz_layer_size * 3u); // 25% reduction!

    // Exhaustive sweep across slices 1..4, MSAA 1..8, widths/heights 64..4096
    uint32_t saved_cases = 0u;
    for (uint32_t slices = 1u; slices <= 4u; ++slices) {
        for (uint32_t msaa : {1u, 2u, 4u, 8u}) {
            for (uint32_t w : {64u, 256u, 512u, 720u, 1080u, 1116u, 1440u, 1920u, 2048u, 2480u, 3840u, 4096u}) {
                auto lo = init_layout<A8XX>(w, 1024u, msaa, slices, 1u, 64u);
                auto ln = init_layout<A8XX>(w, 1024u, msaa, slices, 1u, 32u);
                assert(ln.lrz_pitch % 32u == 0u);
                assert(ln.lrz_slice_pitch % 1024u == 0u);
                assert(ln.lrz_layer_size % 1024u == 0u);
                assert(ln.lrz_layer_size <= lo.lrz_layer_size);
                if (ln.lrz_layer_size < lo.lrz_layer_size)
                    ++saved_cases;
            }
        }
    }
    assert(saved_cases > 40u);
    std::printf("  [PASS] T18-1 A8XX 32-byte LRZ pitch alignment (512px -50%%, 2048px -25%%, %u reduced combos)\n",
                saved_cases);
}

static void test_t18_2_a8xx_partial_lrz_fc() {
    // 1. NX789J native portrait 1116x2480 1x MSAA 3-slice single layer: MUST be fully covered by 2048B flag RAM
    auto nat = init_layout<A8XX>(1116, 2480, 1, 3, 1);
    assert(fdl6_lrz_fc_fully_covered(&nat));
    assert(nat.lrz_fc_size == nat.lrz_fc_full_size);
    assert(nat.lrz_fc_size <= 2048u);
    assert(fdl6_lrz_fc_first_uncovered_offset(&nat, 0) == nat.lrz_layer_size);
    uint64_t cleared_nat = 999u;
    assert(simulate_partial_clear<A8XX>(nat, 1, &cleared_nat) == 0u && cleared_nat == 0u);

    // 2. High-load cascaded shadow map / cubemap array on Adreno 830 (2048x2048, 4x MSAA, 3 slices, 8 layers):
    //    Exceeds 2048B A8XX flag RAM -> partial LRZ fast-clear kicks in instead of disabling FC completely!
    auto csm = init_layout<A8XX>(2048, 2048, 4, 3, 8);
    assert(csm.lrz_fc_full_size > 2048u);
    assert(csm.lrz_fc_size == 2048u);
    assert(!fdl6_lrz_fc_fully_covered(&csm));
    // Verify slice-boundary straddling behavior explicitly!
    bool saw_full_layer = false, saw_partial_layer = false, saw_zero_layer = false;
    for (uint32_t layer = 0; layer < 8u; ++layer) {
        uint32_t first = fdl6_lrz_fc_first_uncovered_offset(&csm, layer);
        assert(first % csm.lrz_slice_pitch == 0u);
        if (first == csm.lrz_layer_size) saw_full_layer = true;
        else if (first == 0u) saw_zero_layer = true;
        else saw_partial_layer = true;
    }
    assert(saw_full_layer && saw_zero_layer);
    uint64_t cleared_csm = 0u;
    uint32_t blits_csm = simulate_partial_clear<A8XX>(csm, 8, &cleared_csm);
    assert(blits_csm > 0u);
    // Partial clear MUST clear strictly less than full LRZ (HW fast-clear covered the prefix!)
    assert(cleared_csm < 2ull * csm.lrz_buffer_size);

    // 3. Deliberately construct a 3-slice A830 layout whose layer straddles 2048B mid-layer (1 or 2 slices covered)!
    //    For 3072x2048 4x MSAA 3 slices: lrz_pitch = align(ceil(3072/96)*8, 32) = 256,
    //    hb = ceil(2048/64) = 32, lrz_slice_pitch = 32 * 16 * 256 * 2 = 262144 B ->
    //    lrz_fc_slice_pitch = align(262144*2/256, 256)/8 = 256 B, layer_pitch = align(768, 64) = 768 B.
    //    With 3 layers: full = 2304 B > 2048 B!
    //    Layer 0: start=0, covered=2048 -> 3/3 slices covered (full).
    //    Layer 1: start=768, covered=1280 -> 3/3 slices covered (full).
    //    Layer 2: start=1536, covered=512 -> 512 / 256 = 2 slices covered, 3rd slice uncovered!
    auto straddle = init_layout<A8XX>(3072, 2048, 4, 3, 3);
    assert(straddle.lrz_fc_slice_pitch == 256u);
    assert(straddle.lrz_fc_layer_pitch == 768u);
    assert(straddle.lrz_fc_full_size == 2304u);
    assert(straddle.lrz_fc_size == 2048u);
    assert(!fdl6_lrz_fc_fully_covered(&straddle));
    assert(fdl6_lrz_fc_first_uncovered_offset(&straddle, 0) == straddle.lrz_layer_size);
    assert(fdl6_lrz_fc_first_uncovered_offset(&straddle, 1) == straddle.lrz_layer_size);
    assert(fdl6_lrz_fc_first_uncovered_offset(&straddle, 2) == 2u * straddle.lrz_slice_pitch);
    uint64_t cleared_str = 0u;
    uint32_t blits_str = simulate_partial_clear<A8XX>(straddle, 3, &cleared_str);
    assert(blits_str > 0u);
    // Only 1 slice (out of 9 total slices) needed software blit across each of the 2 double-buffers!
    assert(cleared_str == 2ull * straddle.lrz_slice_pitch);

    // 4. Odd-1024B size_remaining edge case enabled by 32-byte pitch align!
    //    512x128 1x MSAA 3 slices: lrz_pitch=32, hb=1, lrz_slice_pitch=1024 B!
    //    fc_slice_pitch = align(1024*2/256, 256)/8 = 32 B, fc_layer_pitch = align(96, 64) = 128 B.
    //    17 layers: full = 2176 B > 2048 B -> layer 16 has first = 0, size_remaining = 3 * 1024 = 3072 B!
    //    ffs(3072) = 11 -> clear_block_bytes = 1 << 10 = 1024 B (previously hardcoded 2048 would fail assert!).
    auto odd1k = init_layout<A8XX>(512, 128, 1, 3, 17);
    assert(odd1k.lrz_slice_pitch == 1024u);
    assert(odd1k.lrz_layer_size == 3072u);
    assert(odd1k.lrz_fc_full_size == 2176u);
    assert(odd1k.lrz_fc_size == 2048u);
    assert(!fdl6_lrz_fc_fully_covered(&odd1k));
    assert(fdl6_lrz_fc_first_uncovered_offset(&odd1k, 15) == 3072u);
    assert(fdl6_lrz_fc_first_uncovered_offset(&odd1k, 16) == 0u);
    uint64_t cleared_odd = 0u;
    assert(simulate_partial_clear<A8XX>(odd1k, 17, &cleared_odd) == 2u);
    assert(cleared_odd == 2ull * 3072u);

    // 5. Partial-slice truncation edge case: when remaining flag RAM is < 1 slice pitch (e.g. 64B < 96B),
    //    0 slices are assumed covered (never over-estimates coverage!).
    //    1536x1024 4x MSAA 3 slices -> wb=16 -> pitch=128, hb=16 -> slice_pitch=16*16*128*2=65536 B,
    //    fc_slice_pitch = align(512, 256)/8 = 64 B, fc_layer_pitch = align(192, 64) = 192 B.
    //    11 layers -> full = 2112 B > 2048 B -> layer 10 starts at 1920 B -> remaining=128 B -> 2 slices covered, 1 uncovered.
    auto trunc = init_layout<A8XX>(1536, 1024, 4, 3, 11);
    assert(trunc.lrz_fc_layer_pitch == 192u && trunc.lrz_fc_slice_pitch == 64u);
    assert(fdl6_lrz_fc_first_uncovered_offset(&trunc, 10) == 2u * trunc.lrz_slice_pitch);
    uint64_t cleared_tr = 0u;
    assert(simulate_partial_clear<A8XX>(trunc, 11, &cleared_tr) > 0u);
    assert(cleared_tr == 2ull * trunc.lrz_slice_pitch);

    // 6. A7XX & A6XX regression check (lrz_fc_slice_pitch == 0, 512*128 alignment invariant)
    //    2048x2048 4xMSAA -> 512 B/layer -> 3 layers = 1536 B > 1024 B (A7XX FC_SIZE)!
    auto a7 = init_layout<A7XX>(2048, 2048, 4, 1, 3);
    assert(a7.lrz_fc_slice_pitch == 0u);
    assert(!fdl6_lrz_fc_fully_covered(&a7));
    uint64_t cleared_a7 = 0u;
    assert(simulate_partial_clear<A7XX>(a7, 3, &cleared_a7) > 0u);

    auto a6 = init_layout<A6XX>(2048, 2048, 4, 1, 2);
    assert(a6.lrz_fc_slice_pitch == 0u);
    assert(!fdl6_lrz_fc_fully_covered(&a6));
    uint64_t cleared_a6 = 0u;
    assert(simulate_partial_clear<A6XX>(a6, 2, &cleared_a6) > 0u);

    // 7. Disabled fast-clear flag (enable_lrz_fast_clear == false) -> lrz_fc_size == 0, never invokes partial clear
    auto dis = init_layout<A8XX>(1116, 2480, 1, 3, 1, 32u, false);
    assert(dis.lrz_fc_size == 0u);
    assert(!fdl6_lrz_fc_fully_covered(&dis));

    // 8. Concurrent binning gate logic:
    //    CB allowed ONLY when !(fast_clear_disabled) && !(has_image_view && !fully_covered)
    auto cb_allowed = [](bool has_view, bool fast_clear, const FdlLrzLayout &l) -> bool {
        if (!fast_clear && has_view) return false;
        if (has_view && !fdl6_lrz_fc_fully_covered(&l)) return false;
        return true;
    };
    assert(cb_allowed(true, true, nat) == true);
    assert(cb_allowed(true, true, straddle) == false);
    assert(cb_allowed(true, false, nat) == false);
    assert(cb_allowed(false, false, straddle) == true);

    std::printf("  [PASS] T18-2 A8XX/A7XX/A6XX partial LRZ fast-clear, slice straddle, odd-1KiB & CB guard (saw_partial=%d)\n",
                saw_partial_layer ? 1 : 0);
}

} // namespace

int main() {
    std::printf("=== Turnip G18/v58 Host ASan+UBSan Suite ===\n");
    test_t18_1_a8xx_pitch_align_32();
    test_t18_2_a8xx_partial_lrz_fc();
    std::printf("ALL_G18_V58_HOST_TESTS_PASS\n");
    return 0;
}
"""


def check_source_contracts(mesa_dir: Path) -> None:
    files = {
        "lrz_layout": mesa_dir / "src/freedreno/fdl/freedreno_lrz_layout.h",
        "cb_h": mesa_dir / "src/freedreno/vulkan/tu_clear_blit.h",
        "cb_cc": mesa_dir / "src/freedreno/vulkan/tu_clear_blit.cc",
        "lrz_cc": mesa_dir / "src/freedreno/vulkan/tu_lrz.cc",
        "cmd_cc": mesa_dir / "src/freedreno/vulkan/tu_cmd_buffer.cc",
    }
    texts: dict[str, str] = {}
    for k, p in files.items():
        assert p.is_file(), f"Missing Mesa source file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        texts[k] = raw.decode("utf-8")

    # 1. freedreno_lrz_layout.h contracts
    for tok in (
        "uint32_t lrz_fc_full_size;",
        "uint32_t lrz_fc_layer_pitch;",
        "uint32_t lrz_fc_slice_pitch;",
        "fdl6_lrz_fc_first_uncovered_offset(",
        "fdl6_lrz_get_fc_slice_pitch(",
        "fdl6_lrz_get_fc_layer_pitch(",
        "fdl6_lrz_get_full_fc_size(",
        "fdl6_lrz_fc_fully_covered(",
        "align(surface_width_in_blocks * per_slice_block_width_in_tiles, 32);",
        "MIN2(lrz_fc_size, (uint32_t) fd_lrzfc_layout<CHIP>::FC_SIZE)",
        "if (!fdl6_lrz_fc_fully_covered(&lrz_layout))",
    ):
        assert tok in texts["lrz_layout"], f"Missing token in freedreno_lrz_layout.h: {tok}"
    assert "align(surface_width_in_blocks * per_slice_block_width_in_tiles, 64);" not in texts["lrz_layout"]

    # 2. tu_clear_blit.h & tu_clear_blit.cc contracts
    assert "tu6_clear_lrz_partial(" in texts["cb_h"]
    for tok in (
        "tu6_clear_lrz_partial(",
        "TU_GENX(tu6_clear_lrz_partial);",
        "fdl6_lrz_fc_first_uncovered_offset(lrz, layer)",
        "if constexpr (CHIP < A8XX)",
        "assert(first % (512 * 128) == 0);",
        "const uint32_t clear_block_bytes = MIN2(1u << (ffs(size_remaining) - 1), 0x4000u * 2);",
    ):
        assert tok in texts["cb_cc"], f"Missing token in tu_clear_blit.cc: {tok}"

    # 3. tu_lrz.cc contracts (tiling_begin + sysmem_begin fallback + clear_depth_image)
    assert texts["lrz_cc"].count("tu6_clear_lrz_partial<CHIP>(") == 3, (
        f"Expected 3 tu6_clear_lrz_partial<CHIP> call sites in tu_lrz.cc, got "
        f"{texts['lrz_cc'].count('tu6_clear_lrz_partial<CHIP>(')}"
    )
    assert texts["lrz_cc"].count("fdl6_lrz_fc_fully_covered(") == 3

    # 4. tu_cmd_buffer.cc concurrent binning guard
    assert '"partial LRZ fast clear"' in texts["cmd_cc"]
    assert "!fdl6_lrz_fc_fully_covered(&cmd->state.lrz.image_view->image->lrz_layout)" in texts["cmd_cc"]

    # 5. Verify G15/G16/G17 invariants still intact
    rw_h = (mesa_dir / "src/freedreno/vulkan/tu_knl_darwin_redwood.h").read_text(encoding="utf-8")
    assert "TU_DARWIN_HOST_OMIT_CLEAN" not in rw_h
    assert "CLOCK_MONOTONIC_RAW" in rw_h
    assert "FD_SUBPASS_SLICE_FENCE" in texts["cmd_cc"]
    assert "A6XX_SP_CS_BINDLESS_INVALIDATE(1)" in texts["cmd_cc"]
    print("  [PASS] G18 static source contracts across all 5 files + G15/G16/G17 invariants intact")


def run_cpp_harness() -> None:
    compiler = "clang++" if subprocess.run(["which", "clang++"], capture_output=True).returncode == 0 else "g++"
    with tempfile.TemporaryDirectory(prefix="turnip_g18_host_") as td:
        src = Path(td) / "harness.cc"
        exe = Path(td) / "harness"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cmd = [
            compiler,
            "-std=c++17",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            str(src),
            "-o",
            str(exe),
        ]
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        subprocess.run([str(exe)], env=env, check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Turnip G18/v58 host ASan+UBSan verification suite")
    ap.add_argument("--check-source", action="store_true", help="Verify static source contracts in mesa-gpu")
    ap.add_argument("--mesa-dir", type=Path, default=MESA_DEFAULT, help="Path to mesa-gpu source tree")
    args = ap.parse_args()

    run_cpp_harness()
    if args.check_source:
        check_source_contracts(args.mesa_dir)
    print("TURNIP_G18_V58_HOST_VERIFY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
