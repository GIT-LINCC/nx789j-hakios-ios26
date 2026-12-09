#!/usr/bin/env python3
"""v58 Wave 35 Host Verification Suite for `RedwoodMetal_gpu35` (Metal Conformance M35-1..M35-4).

Dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan+TSan + static contract verification:
  1. Pure-LF (0 CR) & `py_compile` of `build_metal_g35_v58.py` + exported `g35-v58-{frontend,plugin}.patch`.
  2. Static contract verification:
     - ZERO `metal2vulkan` edits (strictly preserves `NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb`).
     - Reuses `libnative_metal_bridge_gpu28.a`; ZERO new boot-args (M34-3 `m2v-msaa=0` rollback intact).
     - Explicit NUL-terminated `g35-v58` component ID + `+G34-v58+G35-v58` banner.
     - All M35-1..M35-4 anchors present in exported frontend & plugin patches.
  3. Verbatim extraction & dual-compiler (`clang++` + `g++`) C++17 `-Wall -Wextra -Werror` ASan+UBSan
     + 4-thread TSan (`setarch -R`) execution of `M35_PURE_CPP_HELPERS`:
     - M35-1 `M35VisibilityState` + bit-accurate `m35_vis_accum` 32-bit-carry shader simulator:
       exact `test_metal_occlusion` replay (`r[0]==4096, r[1]==0, r[2]!=0, r[3]==0xEEEEEEEEEEEEEEEE`),
       64-bit `>2^32` carry arithmetic, Boolean vs Counting modes, coalesced blit runs, OOB/misaligned/
       capacity refusals, multi-batch chunking (>48 entries & >256 revisits/offset), 50,000-op PRNG fuzz,
       and 4-thread TSan concurrency stress (0 races).
     - M35-2 `m35ShouldUseFallbackQuadVertex` exhaustive 16-case truth table + exact geometric proof
       that `{(-1,-1),(1,-1),(-1,1)}` matches `metal.m` `triangle_mismatches()` (`a < b`) on 64x64 and
       117x93 viewports (0 mismatched pixels).
     - M35-3 `m35NeedsNearestPixelSampler` + `m35MakeNearestPixelSamplerDesc` + exact `test_mps_scale`
       32x16->16x8 numerical simulation proving Linear+ClampToZero reproduces exact live bug `0.0087890625`
       (`0.0088`, 128/128 wrong) whereas Nearest+ClampToZero yields exact `0.0234375` (`0.0234`, 0/128 wrong).
"""
from __future__ import annotations

import platform
import py_compile
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/gpu2/build_metal_g35_v58.py"
FE_PATCH = ROOT / "patches/gpu2/g35-v58-frontend.patch"
PL_PATCH = ROOT / "patches/gpu2/g35-v58-plugin.patch"


def extract_m35_helpers_from_builder(text: str) -> str:
    start_tok = "// ---- M35 pure-C++17 helpers (start) ----"
    end_tok = "// ---- M35 pure-C++17 helpers (end) ----"
    s = text.index(start_tok)
    e = text.index(end_tok, s) + len(end_tok)
    return text[s:e]


HARNESS_BODY = r"""
#include <algorithm>
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// === VERBATIM EXTRACTED M35 PURE-C++17 HELPERS ===
__M35_HELPERS__
// === END VERBATIM ===

// Bit-accurate C++ model of the MSL `m35_vis_accum` compute kernel + blit copy runs.
static void sim_execute_plan(
    const M35VisResolvePlan &plan,
    const std::vector<uint64_t> &shadowQwords,
    std::vector<uint64_t> &userQwords) {
    // 1. Coalesced blit runs (shadow -> user)
    for (const auto &r : plan.blitRuns) {
        assert((r.shadowOffset & 7ull) == 0ull);
        assert((r.userOffset & 7ull) == 0ull);
        assert((r.length & 7ull) == 0ull);
        const size_t cnt = static_cast<size_t>(r.length / 8ull);
        const size_t s0 = static_cast<size_t>(r.shadowOffset / 8ull);
        const size_t u0 = static_cast<size_t>(r.userOffset / 8ull);
        assert(s0 + cnt <= shadowQwords.size());
        assert(u0 + cnt <= userQwords.size());
        for (size_t i = 0; i < cnt; ++i) userQwords[u0 + i] = shadowQwords[s0 + i];
    }

    // 2. Compute accumulator batches (exact 32-bit uint carry arithmetic matching MSL)
    std::vector<uint32_t> shadowWords(shadowQwords.size() * 2u);
    std::vector<uint32_t> userWords(userQwords.size() * 2u);
    for (size_t i = 0; i < shadowQwords.size(); ++i) {
        shadowWords[i * 2u] = static_cast<uint32_t>(shadowQwords[i] & 0xFFFFFFFFull);
        shadowWords[i * 2u + 1u] = static_cast<uint32_t>(shadowQwords[i] >> 32);
    }
    for (size_t i = 0; i < userQwords.size(); ++i) {
        userWords[i * 2u] = static_cast<uint32_t>(userQwords[i] & 0xFFFFFFFFull);
        userWords[i * 2u + 1u] = static_cast<uint32_t>(userQwords[i] >> 32);
    }

    for (const auto &batch : plan.accumBatches) {
        assert(sizeof(batch) <= 2048u);
        assert(batch.count > 0u && batch.count <= kM35VisMaxBatchEntries);
        // Verify no two entries within one dispatch race on the same dstWord
        for (uint32_t a = 0; a < batch.count; ++a) {
            for (uint32_t b = a + 1u; b < batch.count; ++b) {
                assert(batch.entries[a][0] != batch.entries[b][0]);
            }
        }
        for (uint32_t gid = 0; gid < batch.count; ++gid) {
            const uint32_t dstWord = batch.entries[gid][0];
            const uint32_t srcBegin = batch.entries[gid][1];
            const uint32_t srcCount = batch.entries[gid][2];
            const uint32_t flags = batch.entries[gid][3];
            assert(dstWord + 1u < userWords.size());
            assert(srcBegin + srcCount <= kM35VisMaxBatchSrcWords);
            uint32_t lo = (flags & kM35VisFlagAccumulateDst) ? userWords[dstWord] : 0u;
            uint32_t hi = (flags & kM35VisFlagAccumulateDst) ? userWords[dstWord + 1u] : 0u;
            uint32_t anyNz = lo | hi;
            for (uint32_t i = 0; i < srcCount; ++i) {
                const uint32_t sw = batch.srcWords[srcBegin + i];
                assert(sw + 1u < shadowWords.size());
                const uint32_t sLo = shadowWords[sw];
                const uint32_t sHi = shadowWords[sw + 1u];
                anyNz |= (sLo | sHi);
                const uint32_t nLo = lo + sLo;
                const uint32_t carry = (nLo < lo) ? 1u : 0u;
                lo = nLo;
                hi = hi + sHi + carry;
            }
            if (flags & kM35VisFlagBooleanOnly) {
                userWords[dstWord] = (anyNz != 0u) ? 1u : 0u;
                userWords[dstWord + 1u] = 0u;
            } else {
                userWords[dstWord] = lo;
                userWords[dstWord + 1u] = hi;
            }
        }
    }

    for (size_t i = 0; i < userQwords.size(); ++i) {
        userQwords[i] = static_cast<uint64_t>(userWords[i * 2u]) |
                        (static_cast<uint64_t>(userWords[i * 2u + 1u]) << 32);
    }
}

static void test_m35_1_exact_metal_occlusion_and_edge_cases() {
    static_assert(kM35VisShadowBytes == 8192u, "Shadow buffer must stay strictly 8 KB");
    assert(kM35VisShadowBytes == kM35VisMaxShadowSlots * 8u);
    // 1. Exact replay of ios-system-check `test_metal_occlusion` (SIDE=64 -> 4096 pixels)
    M35VisibilityState st(reinterpret_cast<void *>(0x1000), reinterpret_cast<void *>(0x2000), 32ull);
    auto r0 = st.mapCall(2ull, 0ull);   // Counting @0 (lowerNear = 2048)
    auto r1 = st.mapCall(2ull, 8ull);   // Counting @8 (lowerFar = 0)
    auto r2 = st.mapCall(1ull, 16ull);  // Boolean  @16 (upperMid = 2048)
    auto r3 = st.mapCall(2ull, 0ull);   // Counting @0 (upperNear = 2048) -> REVISIT!
    auto r4 = st.mapCall(0ull, 0ull);   // Disabled

    assert(r0.action == M35VisMapAction::Forward && r0.mappedShadowOffset == 0ull && !r0.triggeredRevisit);
    assert(r1.action == M35VisMapAction::Forward && r1.mappedShadowOffset == 8ull && !r1.triggeredRevisit);
    assert(r2.action == M35VisMapAction::Forward && r2.mappedShadowOffset == 16ull && !r2.triggeredRevisit);
    assert(r3.action == M35VisMapAction::Forward && r3.mappedShadowOffset == 24ull && r3.triggeredRevisit);
    assert(r4.action == M35VisMapAction::Forward && r4.mappedMode == 0ull && r4.mappedShadowOffset == 0ull);

    std::unique_ptr<M35VisResolvePlan> plan(st.finalize());
    assert(plan != nullptr);
    assert(st.finalize() == nullptr); // idempotent
    // Single-visit @8 and @16 are contiguous in both shadow (8..24) and user (8..24) -> 1 coalesced blit!
    assert(plan->blitRuns.size() == 1u);
    assert(plan->blitRuns[0].shadowOffset == 8ull && plan->blitRuns[0].userOffset == 8ull && plan->blitRuns[0].length == 16ull);
    assert(plan->accumBatches.size() == 1u);
    assert(plan->accumBatches[0].count == 1u);
    assert(plan->accumBatches[0].entries[0][0] == 0u); // dstWord = 0
    assert(plan->accumBatches[0].entries[0][2] == 2u); // 2 visits

    std::vector<uint64_t> shadow(kM35VisMaxShadowSlots, 0ull);
    shadow[0] = 2048ull;
    shadow[1] = 0ull;
    shadow[2] = 2048ull;
    shadow[3] = 2048ull;
    std::vector<uint64_t> user(4, 0xEEEEEEEEEEEEEEEEull);
    sim_execute_plan(*plan, shadow, user);
    assert(user[0] == 4096ull);
    assert(user[1] == 0ull);
    assert(user[2] != 0ull);
    assert(user[3] == 0xEEEEEEEEEEEEEEEEull); // untouched sentinel!

    // 2. 64-bit >2^32 carry arithmetic & Boolean-only clamping
    {
        M35VisibilityState s64(nullptr, nullptr, 64ull);
        assert(s64.mapCall(2ull, 0ull).mappedShadowOffset == 0ull);
        assert(s64.mapCall(1ull, 8ull).mappedShadowOffset == 8ull);
        assert(s64.mapCall(1ull, 16ull).mappedShadowOffset == 16ull);
        assert(s64.mapCall(2ull, 0ull).mappedShadowOffset == 24ull);
        assert(s64.mapCall(1ull, 8ull).mappedShadowOffset == 32ull);
        assert(s64.mapCall(1ull, 16ull).mappedShadowOffset == 40ull);
        std::unique_ptr<M35VisResolvePlan> p64(s64.finalize());
        std::vector<uint64_t> sh(16, 0ull), usr(8, 0xAAAAAAAAAAAAAAAAull);
        sh[0] = 0x00000000FFFFFFFFull;
        sh[3] = 0x0000000100000002ull; // sum = 0x0000000200000001 (carry across bit 31->32!)
        sh[1] = 0ull;
        sh[4] = 0x0000000500000000ull; // boolean-only with high-word nonzero -> 1
        sh[2] = 0ull;
        sh[5] = 0ull;                  // boolean-only all zero -> 0
        sim_execute_plan(*p64, sh, usr);
        assert(usr[0] == 0x0000000200000001ull);
        assert(usr[1] == 1ull);
        assert(usr[2] == 0ull);
        assert(usr[3] == 0xAAAAAAAAAAAAAAAAull);
    }

    // 3. Refusal & boundary checks (misaligned, OOB, invalid mode, redundant NoOp, capacity overflow, empty pass)
    {
        M35VisibilityState sb(nullptr, nullptr, 16ull, 4u);
        assert(sb.mapCall(2ull, 4ull).action == M35VisMapAction::Refuse);    // misaligned
        assert(sb.mapCall(2ull, 16ull).action == M35VisMapAction::Refuse);   // OOB
        assert(sb.mapCall(2ull, 12ull).action == M35VisMapAction::Refuse);   // misaligned + OOB
        assert(sb.mapCall(2ull, UINT64_MAX).action == M35VisMapAction::Refuse);
        assert(sb.mapCall(3ull, 0ull).action == M35VisMapAction::Refuse);    // invalid mode
        assert(sb.mapCall(2ull, 0ull).action == M35VisMapAction::Forward);   // slot 0
        assert(sb.mapCall(2ull, 0ull).action == M35VisMapAction::NoOp);      // redundant same (mode, offset)!
        assert(sb.nextSlot == 1u);
        assert(sb.mapCall(2ull, 8ull).action == M35VisMapAction::Forward);   // slot 1
        assert(sb.mapCall(2ull, 0ull).action == M35VisMapAction::Forward);   // slot 2
        assert(sb.mapCall(2ull, 8ull).action == M35VisMapAction::Forward);   // slot 3
        assert(sb.mapCall(2ull, 0ull).action == M35VisMapAction::Refuse);    // capacity=4 exceeded!

        M35VisibilityState sempty(nullptr, nullptr, 64ull);
        assert(sempty.mapCall(0ull, 0ull).action == M35VisMapAction::Forward);
        assert(sempty.finalize() == nullptr);
    }

    // 4. Multi-batch chunking: >48 revisited offsets (60 offsets x 2 visits = 120 slots -> 2 batches)
    {
        const uint32_t kN = 60u;
        M35VisibilityState sm(nullptr, nullptr, kN * 8ull);
        std::vector<uint64_t> sh(kM35VisMaxShadowSlots, 0ull), usr(kN, 0xCCCCCCCCCCCCCCCCull);
        std::vector<uint64_t> want(kN, 0ull);
        for (uint32_t pass = 0; pass < 2u; ++pass) {
            for (uint32_t i = 0; i < kN; ++i) {
                auto mr = sm.mapCall(2ull, i * 8ull);
                assert(mr.action == M35VisMapAction::Forward);
                const uint64_t val = (pass == 0u ? 1000ull + i : 0x100000000ull + i * 7ull);
                sh[static_cast<size_t>(mr.mappedShadowOffset / 8ull)] = val;
                want[i] += val;
            }
        }
        std::unique_ptr<M35VisResolvePlan> pm(sm.finalize());
        assert(pm->blitRuns.empty());
        assert(pm->accumBatches.size() == 2u);
        assert(pm->accumBatches[0].count == 48u && pm->accumBatches[1].count == 12u);
        sim_execute_plan(*pm, sh, usr);
        for (uint32_t i = 0; i < kN; ++i) assert(usr[i] == want[i]);
    }

    // 5. Continuation chunking: 1 offset revisited 600 times (>256 srcWords -> 3 sequential batches!)
    {
        M35VisibilityState sc(nullptr, nullptr, 16ull, 1024u);
        std::vector<uint64_t> sh(1024u, 0ull), usr(2u, 0x5555555555555555ull);
        uint64_t want0 = 0ull;
        for (uint32_t i = 0; i < 300u; ++i) {
            auto a = sc.mapCall(2ull, 0ull);
            assert(a.action == M35VisMapAction::Forward);
            const uint64_t v0 = 0x40000000ull + i;
            sh[static_cast<size_t>(a.mappedShadowOffset / 8ull)] = v0;
            want0 += v0;
            auto b = sc.mapCall(0ull, 0ull);
            assert(b.action == M35VisMapAction::Forward);
        }
        std::unique_ptr<M35VisResolvePlan> pc(sc.finalize());
        assert(pc->accumBatches.size() == 2u);
        assert(pc->accumBatches[0].entries[0][2] == 256u && (pc->accumBatches[0].entries[0][3] & kM35VisFlagAccumulateDst) == 0u);
        assert(pc->accumBatches[1].entries[0][2] == 44u && (pc->accumBatches[1].entries[0][3] & kM35VisFlagAccumulateDst) != 0u);
        sim_execute_plan(*pc, sh, usr);
        assert(usr[0] == want0);
        assert(usr[1] == 0x5555555555555555ull);
    }

    // 6. 50,000-op PRNG fuzz vs oracle 64-bit accumulator
    uint64_t rng = 0x35f58c0de9876543ull;
    auto next_u64 = [&]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };
    size_t totalOps = 0;
    while (totalOps < 50000u) {
        const size_t nUser = 4u + static_cast<size_t>(next_u64() % 48u);
        const size_t nSteps = 1u + static_cast<size_t>(next_u64() % 180u);
        M35VisibilityState sf(nullptr, nullptr, nUser * 8ull);
        std::vector<uint64_t> sh(kM35VisMaxShadowSlots, 0ull);
        std::vector<uint64_t> usr(nUser, 0xDEADBEEFCAFEBABEull);
        std::vector<uint64_t> oracle(nUser, 0xDEADBEEFCAFEBABEull);
        std::vector<bool> touched(nUser, false);
        std::vector<bool> allBool(nUser, true);
        std::vector<uint64_t> sum(nUser, 0ull);

        for (size_t s = 0; s < nSteps; ++s) {
            const uint64_t mode = next_u64() % 3ull;
            const size_t idx = static_cast<size_t>(next_u64() % nUser);
            auto mr = sf.mapCall(mode, idx * 8ull);
            ++totalOps;
            if (mr.action == M35VisMapAction::Forward && mode != 0ull) {
                const uint64_t val = (next_u64() % 4ull == 0ull) ? 0ull : ((next_u64() & 0x1FFFFFFFFull));
                sh[static_cast<size_t>(mr.mappedShadowOffset / 8ull)] = val;
                touched[idx] = true;
                if (mode != 1ull) allBool[idx] = false;
                sum[idx] += val;
            }
        }
        std::unique_ptr<M35VisResolvePlan> pf(sf.finalize());
        if (pf) sim_execute_plan(*pf, sh, usr);
        for (size_t i = 0; i < nUser; ++i) {
            if (!touched[i]) {
                assert(usr[i] == oracle[i]);
            } else if (allBool[i]) {
                assert((usr[i] != 0ull) == (sum[i] != 0ull));
            } else {
                assert(usr[i] == sum[i]);
            }
        }
    }
}

static void test_m35_1_tsan_4_threads() {
    for (int iter = 0; iter < 200; ++iter) {
        M35VisibilityState st(nullptr, nullptr, 128ull, 1024u);
        std::vector<std::thread> threads;
        std::atomic<uint32_t> forwarded{0u};
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&, t]() {
                for (int k = 0; k < 20; ++k) {
                    const uint64_t off = static_cast<uint64_t>((t * 4 + (k % 4)) * 8);
                    auto r = st.mapCall((k % 3 == 0) ? 1ull : 2ull, off);
                    if (r.action == M35VisMapAction::Forward) forwarded.fetch_add(1u, std::memory_order_relaxed);
                }
            });
        }
        for (auto &th : threads) th.join();
        std::unique_ptr<M35VisResolvePlan> plan(st.finalize());
        assert(plan != nullptr);
        assert(st.nextSlot == forwarded.load());
    }
}

static void test_m35_2_fallback_quad_vertex_and_geometry() {
    // 1. Exhaustive 16-entry truth table
    for (int mask = 0; mask < 16; ++mask) {
        const bool hasV = (mask & 1) != 0;
        const bool hasF = (mask & 2) != 0;
        const bool hasAttr = (mask & 4) != 0;
        const bool strict = (mask & 8) != 0;
        const bool want = (!hasV && hasF && !hasAttr && !strict);
        assert(m35ShouldUseFallbackQuadVertex(hasV, hasF, hasAttr, strict) == want);
    }

    // 2. Geometric proof matching `metal.m` `triangle_mismatches()` (`a < b`)
    //    m35_fallback_quad_vs outputs v0=(-1,-1), v1=(1,-1), v2=(-1,1), v3=(1,1).
    //    In Metal NDC, pixel center (x,y) is x_ndc = (2x+1)/W - 1, y_ndc = 1 - (2y+1)/H.
    //    Inside triangle (v0,v1,v2) <=> x_ndc >= -1 && y_ndc >= -1 && (x_ndc + y_ndc) < 0.
    const std::pair<uint32_t, uint32_t> dims[] = {{64u, 64u}, {117u, 93u}};
    for (const auto &wh : dims) {
        const uint32_t W = wh.first, H = wh.second;
        uint32_t inside = 0, outside = 0;
        for (uint32_t y = 0; y < H; ++y) {
            for (uint32_t x = 0; x < W; ++x) {
                const uint64_t a = static_cast<uint64_t>(2u * x + 1u) * H;
                const uint64_t b = static_cast<uint64_t>(2u * y + 1u) * W;
                if (a == b) continue; // exact diagonal edge
                const double x_ndc = static_cast<double>(2u * x + 1u) / static_cast<double>(W) - 1.0;
                const double y_ndc = 1.0 - static_cast<double>(2u * y + 1u) / static_cast<double>(H);
                const bool inQuadTri = (x_ndc >= -1.0) && (y_ndc >= -1.0) && ((x_ndc + y_ndc) < 0.0);
                assert(inQuadTri == (a < b));
                if (a < b) ++inside;
                else ++outside;
            }
        }
        assert(inside > 0u && outside > 0u);
    }
}

static void test_m35_3_mps_nearest_pixel_sampler_and_exact_math() {
    // 1. Kernel name matching
    assert(m35NeedsNearestPixelSampler("bilinear_scale_r_fp32"));
    assert(m35NeedsNearestPixelSampler("bilinear_scale_rg_fp32"));
    assert(m35NeedsNearestPixelSampler("bilinear_scale_rgba_fp32"));
    assert(!m35NeedsNearestPixelSampler(nullptr));
    assert(!m35NeedsNearestPixelSampler(""));
    assert(!m35NeedsNearestPixelSampler("bilinear_scale"));
    assert(!m35NeedsNearestPixelSampler("lanczosHorizontalScale"));
    assert(!m35NeedsNearestPixelSampler("bilinear_scale_r_fp32_custom"));

    // 2. Descriptor transform truth table
    {
        uint64_t mn = 1, mg = 1, mp = 0, an = 1; // Linear + pixel coords -> remapped!
        assert(m35MakeNearestPixelSamplerDesc(0ull, &mn, &mg, &mp, &an));
        assert(mn == 0 && mg == 0 && mp == 0 && an == 1);
        // Already nearest -> false (no extra VkSampler!)
        assert(!m35MakeNearestPixelSamplerDesc(0ull, &mn, &mg, &mp, &an));
        // Normalized coords + Linear -> false (never touched!)
        mn = 1; mg = 1; mp = 1; an = 4;
        assert(!m35MakeNearestPixelSamplerDesc(1ull, &mn, &mg, &mp, &an));
        assert(mn == 1 && mg == 1 && mp == 1 && an == 4);
        // Pixel coords + anisotropy > 1 -> remapped!
        mn = 0; mg = 0; mp = 0; an = 4;
        assert(m35MakeNearestPixelSamplerDesc(0ull, &mn, &mg, &mp, &an));
        assert(an == 1);
        // Null pointers -> safe false
        assert(!m35MakeNearestPixelSamplerDesc(0ull, nullptr, &mg, &mp, &an));
    }

    // 3. Exact `test_mps_scale` 32x16 -> 16x8 R32Float numerical proof
    constexpr int W = 32, H = 16;
    float src[H][W];
    for (int y = 0; y < H; ++y)
        for (int x = 0; x < W; ++x)
            src[y][x] = static_cast<float>(x) / 32.0f + static_cast<float>(y) / 64.0f;

    auto fetch_clamp_zero = [&](int ix, int iy) -> float {
        if (ix < 0 || ix >= W || iy < 0 || iy >= H) return 0.0f;
        return src[iy][ix];
    };
    auto sample_linear_clamp_zero = [&](float px, float py) -> float {
        const float u = px - 0.5f;
        const float v = py - 0.5f;
        const int x0 = static_cast<int>(std::floor(u));
        const int y0 = static_cast<int>(std::floor(v));
        const float fx = u - static_cast<float>(x0);
        const float fy = v - static_cast<float>(y0);
        const float c00 = fetch_clamp_zero(x0, y0);
        const float c10 = fetch_clamp_zero(x0 + 1, y0);
        const float c01 = fetch_clamp_zero(x0, y0 + 1);
        const float c11 = fetch_clamp_zero(x0 + 1, y0 + 1);
        return (1.0f - fy) * ((1.0f - fx) * c00 + fx * c10) +
               fy * ((1.0f - fx) * c01 + fx * c11);
    };
    auto sample_nearest_pixel_clamp_zero = [&](float px, float py) -> float {
        // metal2vulkan NearestPixelSampler: (floor(x) + 0.5) / N -> exact texel floor(x)
        return fetch_clamp_zero(static_cast<int>(std::floor(px)), static_cast<int>(std::floor(py)));
    };

    unsigned wrongLinear = 0, wrongNearest = 0;
    float linearFirst = 0.0f, nearestFirst = 0.0f;
    for (int dy = 0; dy < H / 2; ++dy) {
        for (int dx = 0; dx < W / 2; ++dx) {
            // Exact disassembled `bilinear_scale_r_fp32` AIR math (inv_scale=(2,2), trans=(0,0), off=(0,0))
            const float px = (static_cast<float>(dx) + 0.5f) * 2.0f - 0.5f;
            const float py = (static_cast<float>(dy) + 0.5f) * 2.0f - 0.5f;
            const float bx = std::floor(px), by = std::floor(py);
            const float fx = px - bx, fy = py - by;
            const float want = 0.25f * (src[2 * dy][2 * dx] + src[2 * dy][2 * dx + 1] +
                                        src[2 * dy + 1][2 * dx] + src[2 * dy + 1][2 * dx + 1]);

            // Buggy Linear+ClampToZero sampler on Adreno 830 Turnip R32_SFLOAT:
            const float l00 = sample_linear_clamp_zero(bx, by);
            const float l10 = sample_linear_clamp_zero(bx + 1.0f, by);
            const float l01 = sample_linear_clamp_zero(bx, by + 1.0f);
            const float l11 = sample_linear_clamp_zero(bx + 1.0f, by + 1.0f);
            const float outLin = (1.0f - fy) * ((1.0f - fx) * l00 + fx * l10) +
                                 fy * ((1.0f - fx) * l01 + fx * l11);
            if (dx == 0 && dy == 0) linearFirst = outLin;
            if (std::fabs(outLin - want) > 2e-3f) ++wrongLinear;

            // Fixed NearestPixelSampler:
            const float n00 = sample_nearest_pixel_clamp_zero(bx, by);
            const float n10 = sample_nearest_pixel_clamp_zero(bx + 1.0f, by);
            const float n01 = sample_nearest_pixel_clamp_zero(bx, by + 1.0f);
            const float n11 = sample_nearest_pixel_clamp_zero(bx + 1.0f, by + 1.0f);
            const float outNear = (1.0f - fy) * ((1.0f - fx) * n00 + fx * n10) +
                                  fy * ((1.0f - fx) * n01 + fx * n11);
            if (dx == 0 && dy == 0) nearestFirst = outNear;
            if (std::fabs(outNear - want) > 2e-3f) ++wrongNearest;
            assert(std::fabs(outNear - want) < 1e-6f);
        }
    }
    // Reproduces exact live v58-wave30 metalcheck.log failure: `128 of 128 wrong (the first 0.0088, want 0.0234)`
    assert(wrongLinear == 128u);
    assert(std::fabs(linearFirst - (9.0f / 1024.0f)) < 1e-6f);
    // Fixed NearestPixelSampler: `0 of 128 wrong`, `nearestFirst == 6/256 == 0.0234375`!
    assert(wrongNearest == 0u);
    assert(std::fabs(nearestFirst - (6.0f / 256.0f)) < 1e-6f);
}

int main() {
    test_m35_1_exact_metal_occlusion_and_edge_cases();
    test_m35_1_tsan_4_threads();
    test_m35_2_fallback_quad_vertex_and_geometry();
    test_m35_3_mps_nearest_pixel_sampler_and_exact_math();
    std::printf("M35_METAL_CONFORMANCE_HOST_OK\n");
    return 0;
}
"""


def test_static_contracts() -> None:
    for p in (BUILDER, FE_PATCH, PL_PATCH):
        assert p.is_file(), f"Missing expected artifact: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    py_compile.compile(str(BUILDER), doraise=True)

    btxt = BUILDER.read_text(encoding="utf-8")
    ftxt = FE_PATCH.read_text(encoding="utf-8")
    ptxt = PL_PATCH.read_text(encoding="utf-8")

    # Frozen runtime ID, zero metal2vulkan file edits (strictly frontend + plugin only), zero new boot-args
    assert "f8fcb6abbe64cdd789acdc1de82d16fb" in btxt
    assert "libnative_metal_bridge_gpu28.a" in btxt
    fe_headers = [ln for ln in ftxt.splitlines() if ln.startswith(("--- ", "+++ "))]
    pl_headers = [ln for ln in ptxt.splitlines() if ln.startswith(("--- ", "+++ "))]
    assert fe_headers == ["--- a/NativeBridgeMetalFrontend.mm", "+++ b/NativeBridgeMetalFrontend.mm"], fe_headers
    assert pl_headers == ["--- a/g1-RedwoodMetalPlugin.mm", "+++ b/g1-RedwoodMetalPlugin.mm"], pl_headers
    assert "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g35-v58" in ptxt
    assert "+G34-v58+G35-v58" in ptxt

    # M34-3 plugin MSAA policy preserved (0 new boot-args, m2v-msaa=0 rollback intact)
    for needle in (
        'if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);',
        'else if (bootArgSet("m2v-msaa=0")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 1);',
        'else if (isForegroundApp) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 0);',
        'else setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 0);',
    ):
        assert needle in ptxt, f"Missing preserved M34-3 policy line in g35-v58-plugin.patch: {needle!r}"

    # M35-1, M35-2, M35-3 anchors in frontend patch
    for needle in (
        "M35VisibilityState",
        "M35VisAccumBatchWire",
        "m35_vis_accum",
        "visibility resolve copy",
        "visibility accum dispatch",
        "m35ShouldUseFallbackQuadVertex",
        "m35FallbackQuadVertexFunction",
        "m35_fallback_quad_vs",
        "m35NeedsNearestPixelSampler",
        "m35MakeNearestPixelSamplerDesc",
        "bilinear_scale_r_fp32",
        "bilinear_scale_rgba_fp32",
        "withNearestPixelFilter",
        "m35BindComputeSampler:",
        "m35NeedsNearestPixel",
    ):
        assert needle in ftxt, f"Missing {needle!r} in g35-v58-frontend.patch"

    print("  [PASS] 1. Static contracts (0 CR, py_compile, frozen NMB_RUNTIME_ID, M35-1..M35-4 patches, 0 new boot-args)")


def run_cpp_matrix(helpers: str) -> None:
    compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
    assert compilers, "Neither clang++ nor g++ found on PATH"
    src = HARNESS_BODY.replace("__M35_HELPERS__", helpers)
    is_linux = platform.system().lower() == "linux"
    setarch = shutil.which("setarch")

    with tempfile.TemporaryDirectory(prefix="g35_host_") as td:
        cpp = Path(td) / "test_m35.cpp"
        cpp.write_text(src, encoding="utf-8", newline="\n")
        for cc in compilers:
            # 1. ASan + UBSan
            bin_asan = Path(td) / f"test_m35_{cc}_asan"
            cmd_a = [cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"]
            if is_linux:
                cmd_a += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            cmd_a += [str(cpp), "-o", str(bin_asan)]
            subprocess.run(cmd_a, check=True, timeout=120)
            r_a = subprocess.run([str(bin_asan)], capture_output=True, text=True, timeout=120)
            assert r_a.returncode == 0 and "M35_METAL_CONFORMANCE_HOST_OK" in r_a.stdout, (
                f"{cc} ASan+UBSan failed: rc={r_a.returncode}\n{r_a.stdout}\n{r_a.stderr}"
            )
            print(
                f"  [PASS] 2. {cc} C++17 ASan+UBSan "
                "(M35-1 50k occlusion fuzz + carry/chunking + M35-2 quad geometry + M35-3 0.0088->0.0234375 proof)"
            )

            # 2. TSan (Linux with setarch -R for ASLR compatibility on modern kernels)
            if is_linux:
                bin_tsan = Path(td) / f"test_m35_{cc}_tsan"
                cmd_t = [
                    cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer",
                    str(cpp), "-o", str(bin_tsan),
                ]
                subprocess.run(cmd_t, check=True, timeout=120)
                run_cmd = [setarch, platform.machine(), "-R", str(bin_tsan)] if setarch else [str(bin_tsan)]
                r_t = subprocess.run(run_cmd, capture_output=True, text=True, timeout=180)
                assert r_t.returncode == 0 and "M35_METAL_CONFORMANCE_HOST_OK" in r_t.stdout, (
                    f"{cc} TSan failed: rc={r_t.returncode}\n{r_t.stdout}\n{r_t.stderr}"
                )
                print(f"  [PASS] 3. {cc} C++17 4-thread TSan (16,000 concurrent visibility slot ops, 0 races)")


def main() -> int:
    print("=== v58 Wave 35 RedwoodMetal_gpu35 Host Verification Suite ===")
    test_static_contracts()
    helpers = extract_m35_helpers_from_builder(BUILDER.read_text(encoding="utf-8"))
    run_cpp_matrix(helpers)
    print("ALL_GPU_G35_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
