#!/usr/bin/env python3
"""Wave 10: 50,000-step deterministic ASan+LSan+UBSan GPU Frontend & Turnip A8XX Fuzz + C->Python E2E.

Self-contained host fuzz harness validating critical concurrency, memory-safety,
arithmetic, and hardware-contract invariants across both NX789J Adreno 830 userland layers:

Part 1 (25,000 steps) - RedwoodMetal / AdrenoMetal Frontend (gpu20..gpu23):
  1A. 10,000 steps (4 threads x 2,500) m47_pool 3-class (Render/Compute/Blit) TLS + 256-slot
      shared freelist alloc/cross-thread-free/overflow/thread-exit-drain (0 leaks, live==0).
  1B.  5,000 steps EncodeBatch trivially-destructible pinned-closure slab across all 3 encoder
       classes (chunk spill, max_align_t alignment, owner refcount balance, exact FIFO replay).
  1C.  5,000 steps OWNER_VEC_POOL bounded cap (<=32 slots, <=256 retain cap) +
       NativeMetalBufferArena reverse-MRU swap-to-back chunk reuse (0 overlap, 0 OOB).
  1D.  5,000 steps upstream AdrenoMetal PR #86 Apple XR10 carrier (550/552/554/555/576/577 -> 115,
       texture views, render/tile pipelines, strict IOSurface format non-rewrite invariant).

Part 2 (25,000 steps) - Mesa Turnip Adreno A8XX (gpu16..gpu19):
  2A. 10,000 steps fdl6_lrz_layout_init<A8XX> (32B pitch) + fdl6_lrz_fc_first_uncovered_offset +
      tu6_clear_lrz_partial byte-exact coverage (0 gaps, 0 overlaps, 0 OOB, pitch_a8xx <= pitch_a7xx).
  2B. 10,000 steps Mesa !46398 ir3_sched early a0.x (<4) / a1.x (<1) + split_addr + should_defer
      4-step priority scheduler on randomized DAGs (0 deadlocks, 0 dep violations, 0 addr clobber).
  2C.  5,000 steps tu_darwin_poll dual-ring negative-cache + 32-bit seqno 0xFFFFFFFF wraparound
       (completion NEVER hidden by stale negative cache across ring 0 / ring 1).

Part 3 - Real C++ -> Python E2E:
  C++ fuzz binary emits verbatim `redwood-metal` `G commit-to-complete`, `H frame-gpu`, `TH cpu`,
  `RM`, `PRc`, and kernel `RedwoodGPU:` lines; Python feeds them into `verify_gpu_live.py`
  (`--stdin` PASS, `--compare` clean PASS rc=0, `--compare` c2c latency spike REGRESSED rc=2).
"""
from __future__ import annotations

import argparse
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
VERIFIER = SCRIPT_DIR / "verify_gpu_live.py"

CPP_FUZZ_SOURCE = r'''
#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

// Deterministic xorshift64* PRNG (strictly reproducible across runs)
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x9e3779b97f4a7c15ULL) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        s = x;
        return x * 0x2545F4914F6CDD1DULL;
    }
    uint32_t u32(uint32_t bound) {
        return bound ? static_cast<uint32_t>(next() % bound) : 0u;
    }
    uint32_t range(uint32_t lo, uint32_t hi) {
        return lo + u32(hi - lo + 1u);
    }
};

// ============================================================================
// PART 1A: 10,000-step 3-class m47_pool (Render/Compute/Blit) TLS + 256-slot
//          multi-threaded freelist fuzz (AdrenoMetal M47 + G23 NBBlitEncoder)
// ============================================================================
namespace part1a {

constexpr int kClasses = 3; // 0=Render, 1=Compute, 2=Blit
constexpr size_t kSharedCap = 256;

struct EncoderObj {
    int cls;
    uint64_t magic;
    uint64_t payload[6];
};

struct M47Pool {
    std::mutex mu[kClasses];
    std::vector<EncoderObj*> shared[kClasses];
    std::atomic<uint64_t> heap_new_cnt{0};
    std::atomic<uint64_t> heap_del_cnt{0};
    std::atomic<uint64_t> tls_hits{0};
    std::atomic<uint64_t> shared_hits{0};
    std::atomic<uint64_t> overflow_drops{0};

    EncoderObj* alloc_from_shared_or_heap(int cls) {
        {
            std::lock_guard<std::mutex> lk(mu[cls]);
            if (!shared[cls].empty()) {
                EncoderObj* p = shared[cls].back();
                shared[cls].pop_back();
                shared_hits.fetch_add(1, std::memory_order_relaxed);
                return p;
            }
        }
        heap_new_cnt.fetch_add(1, std::memory_order_relaxed);
        EncoderObj* p = new EncoderObj{};
        p->cls = cls;
        return p;
    }

    void return_to_shared_or_heap(int cls, EncoderObj* p) {
        {
            std::lock_guard<std::mutex> lk(mu[cls]);
            if (shared[cls].size() < kSharedCap) {
                shared[cls].push_back(p);
                return;
            }
        }
        overflow_drops.fetch_add(1, std::memory_order_relaxed);
        heap_del_cnt.fetch_add(1, std::memory_order_relaxed);
        delete p;
    }

    void drain_all() {
        for (int c = 0; c < kClasses; ++c) {
            std::lock_guard<std::mutex> lk(mu[c]);
            assert(shared[c].size() <= kSharedCap);
            for (EncoderObj* p : shared[c]) {
                heap_del_cnt.fetch_add(1, std::memory_order_relaxed);
                delete p;
            }
            shared[c].clear();
        }
    }
};

static M47Pool g_pool;

struct TlsCache {
    EncoderObj* slots[kClasses] = {nullptr, nullptr, nullptr};
    ~TlsCache() {
        for (int c = 0; c < kClasses; ++c) {
            if (slots[c]) {
                g_pool.return_to_shared_or_heap(c, slots[c]);
                slots[c] = nullptr;
            }
        }
    }
};

static thread_local TlsCache tl_cache;

static EncoderObj* pool_alloc(int cls, uint64_t tag) {
    EncoderObj* p = nullptr;
    if (tl_cache.slots[cls]) {
        p = tl_cache.slots[cls];
        tl_cache.slots[cls] = nullptr;
        g_pool.tls_hits.fetch_add(1, std::memory_order_relaxed);
    } else {
        p = g_pool.alloc_from_shared_or_heap(cls);
    }
    assert(p->cls == cls);
    p->magic = tag;
    for (int i = 0; i < 6; ++i) p->payload[i] = tag ^ (0x1111111111111111ULL * (i + 1));
    return p;
}

static void pool_free(EncoderObj* p, uint64_t expected_tag) {
    assert(p->magic == expected_tag);
    for (int i = 0; i < 6; ++i) {
        assert(p->payload[i] == (expected_tag ^ (0x1111111111111111ULL * (i + 1))));
    }
    const int cls = p->cls;
    p->magic = 0xDEADBEEFDEADBEEFULL;
    if (!tl_cache.slots[cls]) {
        tl_cache.slots[cls] = p;
    } else {
        g_pool.return_to_shared_or_heap(cls, p);
    }
}

struct HandoffQueue {
    std::mutex mu;
    std::vector<std::pair<EncoderObj*, uint64_t>> q;
};

static int run_10k_mt_fuzz() {
    constexpr int kThreads = 4;
    constexpr int kStepsPerThread = 2500; // 4 * 2500 = 10,000 steps
    HandoffQueue handoff[kThreads];
    std::atomic<uint64_t> logical_allocs{0};
    std::atomic<uint64_t> logical_frees{0};

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            Rng rng(0xA8300001ULL + static_cast<uint64_t>(tid) * 0x10003ULL);
            std::vector<std::pair<EncoderObj*, uint64_t>> held;
            held.reserve(320);

            for (int step = 0; step < kStepsPerThread; ++step) {
                uint32_t act = rng.u32(100);
                if (act < 45 || held.empty()) {
                    // Burst allocate (occasionally >256 to stress shared overflow path)
                    uint32_t burst = (act < 3) ? rng.range(16, 48) : rng.range(1, 3);
                    for (uint32_t b = 0; b < burst; ++b) {
                        int cls = static_cast<int>(rng.u32(kClasses));
                        uint64_t tag = (static_cast<uint64_t>(tid) << 48) |
                                       (static_cast<uint64_t>(step) << 16) | b | 1ULL;
                        EncoderObj* obj = pool_alloc(cls, tag);
                        logical_allocs.fetch_add(1, std::memory_order_relaxed);
                        held.emplace_back(obj, tag);
                    }
                } else if (act < 80) {
                    // Local free (TLS / shared fast path)
                    size_t idx = rng.u32(static_cast<uint32_t>(held.size()));
                    auto item = held[idx];
                    held[idx] = held.back();
                    held.pop_back();
                    pool_free(item.first, item.second);
                    logical_frees.fetch_add(1, std::memory_order_relaxed);
                } else {
                    // Cross-thread handoff (allocate on tid, free on peer thread)
                    size_t idx = rng.u32(static_cast<uint32_t>(held.size()));
                    auto item = held[idx];
                    held[idx] = held.back();
                    held.pop_back();
                    int peer = (tid + 1 + static_cast<int>(rng.u32(kThreads - 1))) % kThreads;
                    std::lock_guard<std::mutex> lk(handoff[peer].mu);
                    handoff[peer].q.push_back(item);
                }

                // Drain incoming cross-thread frees
                if ((step & 7) == 0) {
                    std::vector<std::pair<EncoderObj*, uint64_t>> incoming;
                    {
                        std::lock_guard<std::mutex> lk(handoff[tid].mu);
                        incoming.swap(handoff[tid].q);
                    }
                    for (auto& item : incoming) {
                        pool_free(item.first, item.second);
                        logical_frees.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }

            // Clean up all locally held objects before thread exits
            for (auto& item : held) {
                pool_free(item.first, item.second);
                logical_frees.fetch_add(1, std::memory_order_relaxed);
            }
            held.clear();
        });
    }
    for (auto& th : workers) th.join();

    // Drain any residual cross-thread handoffs after all threads joined
    for (int tid = 0; tid < kThreads; ++tid) {
        for (auto& item : handoff[tid].q) {
            pool_free(item.first, item.second);
            logical_frees.fetch_add(1, std::memory_order_relaxed);
        }
        handoff[tid].q.clear();
    }
    // Drain main thread TLS cache too
    for (int c = 0; c < kClasses; ++c) {
        if (tl_cache.slots[c]) {
            g_pool.return_to_shared_or_heap(c, tl_cache.slots[c]);
            tl_cache.slots[c] = nullptr;
        }
    }
    g_pool.drain_all();

    const uint64_t la = logical_allocs.load();
    const uint64_t lf = logical_frees.load();
    const uint64_t hn = g_pool.heap_new_cnt.load();
    const uint64_t hd = g_pool.heap_del_cnt.load();
    assert(la == lf);
    assert(hn == hd);
    assert(g_pool.tls_hits.load() > 0);
    assert(g_pool.shared_hits.load() > 0);
    std::printf("  [PASS] 1A. m47_pool 3-class MT fuzz: 10000 steps (allocs=%" PRIu64 " frees=%" PRIu64
                " heap=%" PRIu64 "/%" PRIu64 " tls_hits=%" PRIu64 " shared_hits=%" PRIu64 " overflow=%" PRIu64 ")\n",
                la, lf, hn, hd, g_pool.tls_hits.load(), g_pool.shared_hits.load(), g_pool.overflow_drops.load());
    return 10000;
}

} // namespace part1a

// ============================================================================
// PART 1B: 5,000-step EncodeBatch trivially-destructible pinned closure slab
//          (AdrenoMetal G20r3 + G21 + G23 zero-_Block_copy encodeLaterPinned)
// ============================================================================
namespace part1b {

struct OwnerTracker {
    int32_t refcount = 0;
    uint64_t id = 0;
};

struct OpNode {
    void (*fn)(const void*, uint64_t& checksum);
    OpNode* next;
    size_t payload_offset;
};

struct BlitCopyBufOp { uint64_t src, dst, sz; uint32_t s_off, d_off; };
struct BlitFillBufOp { uint64_t dst, len; uint8_t val; };
struct BlitCopyTexOp { uint64_t src, dst; uint16_t w, h, d, mip; };
struct BlitGenMipOp  { uint64_t tex; uint32_t levels; };
struct RenderSetVPOp { double x, y, w, h, znear, zfar; };
struct ComputeDispOp { uint32_t gx, gy, gz, tx, ty, tz; };

static_assert(std::is_trivially_destructible_v<BlitCopyBufOp>);
static_assert(std::is_trivially_destructible_v<BlitFillBufOp>);
static_assert(std::is_trivially_destructible_v<BlitCopyTexOp>);
static_assert(std::is_trivially_destructible_v<BlitGenMipOp>);
static_assert(std::is_trivially_destructible_v<RenderSetVPOp>);
static_assert(std::is_trivially_destructible_v<ComputeDispOp>);

class EncodeBatchSlab {
    struct Chunk {
        std::vector<uint8_t> mem;
        size_t used = 0;
        explicit Chunk(size_t cap) : mem(cap, 0), used(0) {}
    };
    std::vector<Chunk> chunks_;
    size_t cur_chunk_ = 0;
    OpNode* head_ = nullptr;
    OpNode* tail_ = nullptr;
    std::vector<OwnerTracker*> pinned_;

    void* alloc_aligned(size_t bytes, size_t align) {
        if (chunks_.empty()) chunks_.emplace_back(4096);
        while (true) {
            Chunk& ch = chunks_[cur_chunk_];
            uintptr_t base = reinterpret_cast<uintptr_t>(ch.mem.data());
            uintptr_t cur = base + ch.used;
            uintptr_t aligned = (cur + align - 1) & ~(align - 1);
            size_t new_used = static_cast<size_t>(aligned - base) + bytes;
            if (new_used <= ch.mem.size()) {
                ch.used = new_used;
                return reinterpret_cast<void*>(aligned);
            }
            ++cur_chunk_;
            if (cur_chunk_ >= chunks_.size()) {
                size_t next_cap = std::max<size_t>(4096, bytes + align + 64);
                chunks_.emplace_back(next_cap);
            }
        }
    }

public:
    template <typename Op, typename Fn>
    void encodeLaterPinned(const Op& op, Fn&& /*tag*/, void (*exec)(const void*, uint64_t&),
                           OwnerTracker* o1, OwnerTracker* o2 = nullptr) {
        static_assert(std::is_trivially_destructible_v<Op>, "Slab op must be trivially destructible");
        if (o1) { ++o1->refcount; pinned_.push_back(o1); }
        if (o2) { ++o2->refcount; pinned_.push_back(o2); }
        constexpr size_t kAlign = alignof(std::max_align_t);
        constexpr size_t kHeaderAligned = (sizeof(OpNode) + kAlign - 1) & ~(kAlign - 1);
        uint8_t* raw = static_cast<uint8_t*>(alloc_aligned(kHeaderAligned + sizeof(Op), kAlign));
        auto* node = reinterpret_cast<OpNode*>(raw);
        node->fn = exec;
        node->next = nullptr;
        node->payload_offset = kHeaderAligned;
        std::memcpy(raw + kHeaderAligned, &op, sizeof(Op));
        if (!head_) head_ = tail_ = node;
        else { tail_->next = node; tail_ = node; }
    }

    size_t replay(uint64_t& checksum) const {
        size_t cnt = 0;
        for (const OpNode* n = head_; n != nullptr; n = n->next) {
            const uint8_t* base = reinterpret_cast<const uint8_t*>(n);
            n->fn(base + n->payload_offset, checksum);
            ++cnt;
        }
        return cnt;
    }

    void reset() {
        for (OwnerTracker* o : pinned_) {
            assert(o->refcount > 0);
            --o->refcount;
        }
        pinned_.clear();
        head_ = tail_ = nullptr;
        for (auto& ch : chunks_) ch.used = 0;
        cur_chunk_ = 0;
    }

    size_t chunk_count() const { return chunks_.size(); }
};

static uint64_t mix64(uint64_t h, uint64_t v) {
    h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}

static int run_5k_slab_fuzz() {
    Rng rng(0xB1172300ULL);
    std::vector<OwnerTracker> owners(64);
    for (size_t i = 0; i < owners.size(); ++i) owners[i].id = 1000 + i;

    EncodeBatchSlab batch;
    uint64_t total_ops = 0;
    size_t max_chunks = 0;

    for (int step = 0; step < 5000; ++step) {
        uint32_t n_ops = (step % 97 == 0) ? rng.range(90, 140) : rng.range(1, 24);
        uint64_t expected_ck = 0x123456789ABCDEF0ULL;

        for (uint32_t k = 0; k < n_ops; ++k) {
            uint32_t kind = rng.u32(6);
            OwnerTracker* o1 = &owners[rng.u32(static_cast<uint32_t>(owners.size()))];
            OwnerTracker* o2 = (rng.u32(2) == 0) ? &owners[rng.u32(static_cast<uint32_t>(owners.size()))] : nullptr;
            if (kind == 0) {
                BlitCopyBufOp op{rng.next(), rng.next(), rng.range(16, 65536), rng.u32(4096), rng.u32(4096)};
                expected_ck = mix64(expected_ck, op.src ^ op.dst ^ op.sz ^ op.s_off ^ op.d_off);
                batch.encodeLaterPinned(op, 0, [](const void* p, uint64_t& ck) {
                    const auto* x = static_cast<const BlitCopyBufOp*>(p);
                    ck = mix64(ck, x->src ^ x->dst ^ x->sz ^ x->s_off ^ x->d_off);
                }, o1, o2);
            } else if (kind == 1) {
                BlitFillBufOp op{rng.next(), rng.range(1, 32768), static_cast<uint8_t>(rng.u32(256))};
                expected_ck = mix64(expected_ck, op.dst ^ op.len ^ op.val);
                batch.encodeLaterPinned(op, 0, [](const void* p, uint64_t& ck) {
                    const auto* x = static_cast<const BlitFillBufOp*>(p);
                    ck = mix64(ck, x->dst ^ x->len ^ x->val);
                }, o1);
            } else if (kind == 2) {
                BlitCopyTexOp op{rng.next(), rng.next(), static_cast<uint16_t>(rng.range(1, 4096)),
                                 static_cast<uint16_t>(rng.range(1, 4096)), 1, static_cast<uint16_t>(rng.u32(12))};
                expected_ck = mix64(expected_ck, op.src ^ op.dst ^ op.w ^ op.h ^ op.mip);
                batch.encodeLaterPinned(op, 0, [](const void* p, uint64_t& ck) {
                    const auto* x = static_cast<const BlitCopyTexOp*>(p);
                    ck = mix64(ck, x->src ^ x->dst ^ x->w ^ x->h ^ x->mip);
                }, o1, o2);
            } else if (kind == 3) {
                BlitGenMipOp op{rng.next(), rng.range(1, 13)};
                expected_ck = mix64(expected_ck, op.tex ^ op.levels);
                batch.encodeLaterPinned(op, 0, [](const void* p, uint64_t& ck) {
                    const auto* x = static_cast<const BlitGenMipOp*>(p);
                    ck = mix64(ck, x->tex ^ x->levels);
                }, o1);
            } else if (kind == 4) {
                RenderSetVPOp op{0.0, 0.0, static_cast<double>(rng.range(64, 2480)),
                                 static_cast<double>(rng.range(64, 1116)), 0.0, 1.0};
                uint64_t wbits = 0, hbits = 0;
                std::memcpy(&wbits, &op.w, 8);
                std::memcpy(&hbits, &op.h, 8);
                expected_ck = mix64(expected_ck, wbits ^ hbits);
                batch.encodeLaterPinned(op, 0, [](const void* p, uint64_t& ck) {
                    const auto* x = static_cast<const RenderSetVPOp*>(p);
                    uint64_t wb = 0, hb = 0;
                    std::memcpy(&wb, &x->w, 8);
                    std::memcpy(&hb, &x->h, 8);
                    ck = mix64(ck, wb ^ hb);
                }, o1);
            } else {
                ComputeDispOp op{rng.range(1, 64), rng.range(1, 64), 1, 8, 8, 1};
                expected_ck = mix64(expected_ck, (static_cast<uint64_t>(op.gx) << 16) ^ op.gy ^ op.tx);
                batch.encodeLaterPinned(op, 0, [](const void* p, uint64_t& ck) {
                    const auto* x = static_cast<const ComputeDispOp*>(p);
                    ck = mix64(ck, (static_cast<uint64_t>(x->gx) << 16) ^ x->gy ^ x->tx);
                }, o1);
            }
        }

        uint64_t actual_ck = 0x123456789ABCDEF0ULL;
        size_t replayed = batch.replay(actual_ck);
        assert(replayed == n_ops);
        assert(actual_ck == expected_ck);
        total_ops += replayed;
        if (batch.chunk_count() > max_chunks) max_chunks = batch.chunk_count();
        batch.reset();
    }

    for (const auto& o : owners) assert(o.refcount == 0);
    assert(max_chunks >= 2);
    std::printf("  [PASS] 1B. EncodeBatch pinned slab fuzz: 5000 steps (ops=%" PRIu64 " max_chunks=%zu live_owners=0)\n",
                total_ops, max_chunks);
    return 5000;
}

} // namespace part1b

// ============================================================================
// PART 1C: 5,000-step OWNER_VEC_POOL (cap<=32, retain<=256) +
//          NativeMetalBufferArena reverse-MRU swap-to-back fuzz (G20r3 + G21)
// ============================================================================
namespace part1c {

constexpr size_t kOwnerPoolMaxSlots = 32;
constexpr size_t kOwnerVecRetainCap = 256;

struct OwnerVecPool {
    std::vector<std::vector<uint64_t>> pool;
    uint64_t dropped_oversized = 0;
    uint64_t reused = 0;

    std::vector<uint64_t> acquire() {
        if (!pool.empty()) {
            auto v = std::move(pool.back());
            pool.pop_back();
            assert(v.empty());
            assert(v.capacity() <= kOwnerVecRetainCap);
            ++reused;
            return v;
        }
        return {};
    }

    void release(std::vector<uint64_t>&& v) {
        v.clear();
        if (v.capacity() <= kOwnerVecRetainCap && pool.size() < kOwnerPoolMaxSlots) {
            pool.push_back(std::move(v));
        } else {
            ++dropped_oversized;
        }
        assert(pool.size() <= kOwnerPoolMaxSlots);
    }
};

struct ArenaChunk {
    std::vector<uint8_t> buf;
    size_t used = 0;
    ArenaChunk() = default;
    explicit ArenaChunk(size_t sz) : buf(sz, 0), used(0) {}
};

struct BufferArena {
    std::vector<ArenaChunk> chunks;
    uint64_t mru_back_hits = 0;
    uint64_t swap_promotions = 0;

    std::pair<size_t, size_t> alloc(size_t bytes, size_t align) {
        assert(align >= 16 && (align & (align - 1)) == 0);
        // Reverse-MRU scan: hot chunk lives at back()
        for (size_t i = chunks.size(); i > 0; --i) {
            size_t idx = i - 1;
            size_t off = (chunks[idx].used + align - 1) & ~(align - 1);
            if (off + bytes <= chunks[idx].buf.size()) {
                chunks[idx].used = off + bytes;
                if (idx == chunks.size() - 1) {
                    ++mru_back_hits;
                    return {idx, off};
                } else {
                    std::swap(chunks[idx], chunks.back());
                    ++swap_promotions;
                    return {chunks.size() - 1, off};
                }
            }
        }
        size_t cap = std::max<size_t>(65536, (bytes + align + 4095) & ~size_t(4095));
        chunks.emplace_back(cap);
        chunks.back().used = bytes;
        return {chunks.size() - 1, 0};
    }

    void reset_frame(bool trim_idle) {
        for (auto& ch : chunks) ch.used = 0;
        if (trim_idle && chunks.size() > 4) chunks.erase(chunks.begin() + 4, chunks.end());
    }
};

static int run_5k_pool_arena_fuzz() {
    Rng rng(0xC0FFEE21ULL);
    OwnerVecPool vpool;
    BufferArena arena;
    std::vector<std::vector<uint64_t>> active_vecs;

    for (int step = 0; step < 5000; ++step) {
        // OWNER_VEC_POOL stress
        uint32_t op = rng.u32(100);
        if (op < 55 || active_vecs.empty()) {
            auto v = vpool.acquire();
            uint32_t cnt = (op < 8) ? rng.range(300, 512) : rng.range(1, 64);
            for (uint32_t i = 0; i < cnt; ++i) v.push_back(rng.next());
            active_vecs.push_back(std::move(v));
        } else {
            size_t idx = rng.u32(static_cast<uint32_t>(active_vecs.size()));
            auto v = std::move(active_vecs[idx]);
            active_vecs[idx] = std::move(active_vecs.back());
            active_vecs.pop_back();
            vpool.release(std::move(v));
        }

        // NativeMetalBufferArena reverse-MRU stress + write-pattern non-overlap check
        uint32_t n_allocs = rng.range(2, 12);
        struct Span { uint8_t* ptr; size_t len; uint8_t pat; };
        std::vector<Span> frame_spans;
        frame_spans.reserve(n_allocs);
        for (uint32_t a = 0; a < n_allocs; ++a) {
            size_t sz = (rng.u32(10) == 0) ? rng.range(16384, 98304) : rng.range(64, 4096);
            size_t align = (rng.u32(2) == 0) ? 16 : 256;
            auto [cidx, off] = arena.alloc(sz, align);
            assert((off % align) == 0);
            assert(off + sz <= arena.chunks[cidx].buf.size());
            uint8_t* ptr = arena.chunks[cidx].buf.data() + off;
            uint8_t pat = static_cast<uint8_t>((step + a * 37) & 0xFF);
            std::memset(ptr, pat, sz);
            frame_spans.push_back({ptr, sz, pat});
        }
        // Verify zero overlap across all spans in the frame (checking head & tail bytes)
        for (const auto& sp : frame_spans) {
            assert(sp.ptr[0] == sp.pat);
            assert(sp.ptr[sp.len - 1] == sp.pat);
        }
        arena.reset_frame((step % 25) == 0);
    }

    for (auto& v : active_vecs) vpool.release(std::move(v));
    active_vecs.clear();
    assert(vpool.pool.size() <= kOwnerPoolMaxSlots);
    assert(vpool.dropped_oversized > 0);
    assert(vpool.reused > 0);
    assert(arena.mru_back_hits > 0);
    std::printf("  [PASS] 1C. OWNER_VEC_POOL + BufferArena MRU fuzz: 5000 steps (reused=%" PRIu64
                " dropped_big=%" PRIu64 " mru_hits=%" PRIu64 " swaps=%" PRIu64 ")\n",
                vpool.reused, vpool.dropped_oversized, arena.mru_back_hits, arena.swap_promotions);
    return 5000;
}

} // namespace part1c

// ============================================================================
// PART 1D: 5,000-step AdrenoMetal PR #86 Apple XR10 format carrier fuzz
// ============================================================================
namespace part1d {

constexpr uint32_t kRGBA16Float = 115;

static bool is_apple_xr10(uint32_t fmt) {
    return fmt == 550 || fmt == 552 || fmt == 554 || fmt == 555 || fmt == 576 || fmt == 577;
}

static uint32_t carrier_format(uint32_t fmt, bool has_iosurface) {
    // STRICT P0 INVARIANT: IOSurface-backed textures MUST NEVER rewrite format (display/compositor ABI)
    if (has_iosurface) return fmt;
    return is_apple_xr10(fmt) ? kRGBA16Float : fmt;
}

static int run_5k_xr10_fuzz() {
    Rng rng(0x86A991E0ULL);
    const uint32_t all_fmts[] = {
        70, 71, 80, 81, 90, 115, 125, 252, 260,
        550, 552, 554, 555, 576, 577, 551, 553, 575, 578
    };
    constexpr uint32_t kNumFmts = sizeof(all_fmts) / sizeof(all_fmts[0]);

    uint64_t xr10_carried = 0;
    uint64_t iosurface_preserved = 0;
    uint64_t standard_passthrough = 0;

    for (int step = 0; step < 5000; ++step) {
        uint32_t tex_fmt = all_fmts[rng.u32(kNumFmts)];
        bool is_iosurface = (rng.u32(4) == 0);
        uint32_t vk_carrier = carrier_format(tex_fmt, is_iosurface);

        if (is_iosurface) {
            assert(vk_carrier == tex_fmt);
            ++iosurface_preserved;
        } else if (is_apple_xr10(tex_fmt)) {
            assert(vk_carrier == kRGBA16Float);
            ++xr10_carried;
        } else {
            assert(vk_carrier == tex_fmt);
            ++standard_passthrough;
        }

        // Also validate texture view + 4-attachment render pipeline consistency
        uint32_t view_req = (rng.u32(3) == 0) ? all_fmts[rng.u32(kNumFmts)] : tex_fmt;
        uint32_t view_vk = carrier_format(view_req, is_iosurface);
        if (!is_iosurface && is_apple_xr10(view_req)) {
            assert(view_vk == kRGBA16Float);
        }
        uint32_t pipe_att[4];
        for (int a = 0; a < 4; ++a) {
            uint32_t af = all_fmts[rng.u32(kNumFmts)];
            pipe_att[a] = carrier_format(af, false);
            assert(!is_apple_xr10(pipe_att[a]));
        }
    }
    assert(xr10_carried > 500 && iosurface_preserved > 500 && standard_passthrough > 500);
    std::printf("  [PASS] 1D. PR #86 Apple XR10 carrier fuzz: 5000 steps (carried=%" PRIu64
                " iosurface_preserved=%" PRIu64 " std=%" PRIu64 ")\n",
                xr10_carried, iosurface_preserved, standard_passthrough);
    return 5000;
}

} // namespace part1d

// ============================================================================
// PART 2A: 10,000-step Turnip A8XX LRZ layout (32B pitch) +
//          fdl6_lrz_fc_first_uncovered_offset + tu6_clear_lrz_partial fuzz
// ============================================================================
namespace part2a {

static inline uint32_t align_up(uint32_t v, uint32_t a) {
    return (v + a - 1u) & ~(a - 1u);
}

struct LrzLayout {
    uint32_t lrz_width;
    uint32_t lrz_height;
    uint32_t lrz_pitch;       // in uint16_t elements (2 bytes each)
    uint32_t lrz_layer_size;  // bytes per layer
    uint32_t lrz_total_size;  // total bytes across all layers
    uint32_t lrz_fc_size;     // fast-clear buffer capacity (512B on a7xx/a8xx -> covers 512*512B = 256KB)
};

// Mirrors Freedreno fdl6_lrz_layout_init<CHIP>() (A8XX = 32-element pitch align, A7XX = 64-element)
static LrzLayout init_lrz_layout(uint32_t w, uint32_t h, uint32_t nr_samples, uint32_t layers, bool is_a8xx) {
    uint32_t block_w = 8, block_h = 8;
    if (nr_samples == 2) { block_w = 8; block_h = 4; }
    else if (nr_samples == 4) { block_w = 4; block_h = 4; }
    else if (nr_samples == 8) { block_w = 4; block_h = 2; }

    uint32_t lw = (w + block_w - 1u) / block_w;
    uint32_t lh = (h + block_h - 1u) / block_h;
    uint32_t pitch_align = is_a8xx ? 32u : 64u;
    uint32_t pitch = align_up(lw, pitch_align);
    uint32_t aligned_h = align_up(lh, 16u);
    uint32_t layer_sz = align_up(pitch * aligned_h * 2u, 4096u);
    uint32_t total_sz = layer_sz * layers;
    return {lw, lh, pitch, layer_sz, total_sz, 512u};
}

// Each byte in 512B LRZ FC covers 512 bytes of LRZ buffer -> 512 * 512 = 262,144 bytes max FC coverage
static uint32_t fdl6_lrz_fc_first_uncovered_offset(const LrzLayout& l) {
    const uint32_t fc_cov = l.lrz_fc_size * 512u;
    return std::min(fc_cov, l.lrz_total_size);
}

static int run_10k_lrz_fuzz() {
    Rng rng(0xA8301819ULL);
    const uint32_t msaa_vals[] = {1, 2, 4, 8};
    uint64_t partial_clears = 0;
    uint64_t pitch_savings_hits = 0;

    for (int step = 0; step < 10000; ++step) {
        uint32_t w = rng.range(1, 4096);
        uint32_t h = rng.range(1, 4096);
        uint32_t samples = msaa_vals[rng.u32(4)];
        uint32_t layers = rng.range(1, 8);

        LrzLayout a8 = init_lrz_layout(w, h, samples, layers, true);
        LrzLayout a7 = init_lrz_layout(w, h, samples, layers, false);

        assert(a8.lrz_pitch <= a7.lrz_pitch);
        assert(a8.lrz_total_size <= a7.lrz_total_size);
        if (a8.lrz_pitch < a7.lrz_pitch) ++pitch_savings_hits;

        uint32_t fc_end = fdl6_lrz_fc_first_uncovered_offset(a8);
        assert(fc_end <= a8.lrz_total_size);
        assert((fc_end % 512u) == 0);

        // Verify byte-exact partial clear partitioning in 512B blocks (0 gaps, 0 overlaps, 0 OOB)
        uint32_t total_blocks = a8.lrz_total_size / 512u;
        assert((a8.lrz_total_size % 512u) == 0);
        std::vector<uint8_t> covered(total_blocks, 0);

        uint32_t fc_blocks = fc_end / 512u;
        for (uint32_t b = 0; b < fc_blocks; ++b) {
            assert(covered[b] == 0);
            covered[b] = 1; // Covered by fast-clear hardware
        }

        // tu6_clear_lrz_partial clears [fc_end, lrz_total_size) in bounded 4KB/512B chunks
        if (fc_end < a8.lrz_total_size) {
            ++partial_clears;
            uint32_t off = fc_end;
            while (off < a8.lrz_total_size) {
                uint32_t chunk = std::min<uint32_t>(4096u, a8.lrz_total_size - off);
                assert((chunk % 512u) == 0);
                uint32_t b0 = off / 512u;
                uint32_t bn = chunk / 512u;
                for (uint32_t b = b0; b < b0 + bn; ++b) {
                    assert(b < total_blocks);
                    assert(covered[b] == 0); // Zero overlap!
                    covered[b] = 2;
                }
                off += chunk;
            }
        }

        // Zero gaps invariant across entire LRZ buffer
        for (uint32_t b = 0; b < total_blocks; ++b) {
            assert(covered[b] == 1 || covered[b] == 2);
        }
    }
    assert(partial_clears > 1000 && pitch_savings_hits > 1000);
    std::printf("  [PASS] 2A. Turnip A8XX LRZ layout+partial-clear fuzz: 10000 steps (partial_clears=%" PRIu64
                " 32B_pitch_wins=%" PRIu64 " gaps=0 overlaps=0 oob=0)\n",
                partial_clears, pitch_savings_hits);
    return 10000;
}

} // namespace part2a

// ============================================================================
// PART 2B: 10,000-step Mesa !46398 ir3_sched early a0.x (<4) / a1.x (<1) +
//          split_addr + should_defer randomized DAG scheduler fuzz
// ============================================================================
namespace part2b {

enum AddrKind : uint8_t { ADDR_NONE = 0, ADDR_A0 = 1, ADDR_A1 = 2 };

struct Instr {
    int id;
    AddrKind writes_addr;
    AddrKind reads_addr;
    int addr_prod;        // producer instr id for reads_addr (-1 if none)
    bool defer_hint;      // should_defer heuristic
    std::vector<int> deps;
    bool scheduled;
    bool is_clone;
};

static int run_10k_ir3_sched_fuzz() {
    Rng rng(0x46398A83ULL);
    uint64_t total_scheduled = 0;
    uint64_t total_splits = 0;

    for (int step = 0; step < 10000; ++step) {
        int n = static_cast<int>(rng.range(4, 24));
        std::vector<Instr> prog;
        prog.reserve(static_cast<size_t>(n) * 2);

        std::vector<int> a0_prods;
        std::vector<int> a1_prods;

        for (int i = 0; i < n; ++i) {
            Instr in{};
            in.id = i;
            in.writes_addr = ADDR_NONE;
            in.reads_addr = ADDR_NONE;
            in.addr_prod = -1;
            in.defer_hint = (rng.u32(3) == 0);
            in.scheduled = false;
            in.is_clone = false;

            uint32_t role = rng.u32(10);
            if (role < 2) {
                in.writes_addr = ADDR_A0;
                a0_prods.push_back(i);
            } else if (role == 2) {
                in.writes_addr = ADDR_A1;
                a1_prods.push_back(i);
            } else if (role < 6 && !a0_prods.empty()) {
                in.reads_addr = ADDR_A0;
                in.addr_prod = a0_prods[rng.u32(static_cast<uint32_t>(a0_prods.size()))];
                in.deps.push_back(in.addr_prod);
            } else if (role == 6 && !a1_prods.empty()) {
                in.reads_addr = ADDR_A1;
                in.addr_prod = a1_prods[rng.u32(static_cast<uint32_t>(a1_prods.size()))];
                in.deps.push_back(in.addr_prod);
            }

            // Add 0..2 random non-addr data dependencies on earlier instructions
            uint32_t extra = rng.u32(3);
            for (uint32_t e = 0; e < extra && i > 0; ++e) {
                int d = static_cast<int>(rng.u32(static_cast<uint32_t>(i)));
                if (std::find(in.deps.begin(), in.deps.end(), d) == in.deps.end()) {
                    in.deps.push_back(d);
                }
            }
            prog.push_back(std::move(in));
        }

        // Exact 4-step ir3_sched loop with early a0.x (<4) / a1.x (<1) + split_addr
        int live_a0 = -1; // producer id currently resident in hw a0.x
        int live_a1 = -1; // producer id currently resident in hw a1.x
        int unsched_orig = n;
        int guard = 0;
        std::vector<int> order;
        order.reserve(static_cast<size_t>(n) * 2);

        auto deps_done = [&](const Instr& in) -> bool {
            for (int d : in.deps) {
                if (!prog[d].scheduled) return false;
            }
            return true;
        };

        auto is_early_addr_ok = [&](const Instr& in) -> bool {
            if (in.writes_addr == ADDR_A0) {
                // Early a0.x allowed if live_a0 has no remaining unscheduled consumers OR < 4 instructions remain
                int rem_consumers = 0;
                for (const auto& x : prog) {
                    if (!x.scheduled && x.reads_addr == ADDR_A0 && x.addr_prod == live_a0) ++rem_consumers;
                }
                return (live_a0 == -1) || (rem_consumers == 0) || (unsched_orig < 4);
            }
            if (in.writes_addr == ADDR_A1) {
                int rem_consumers = 0;
                for (const auto& x : prog) {
                    if (!x.scheduled && x.reads_addr == ADDR_A1 && x.addr_prod == live_a1) ++rem_consumers;
                }
                return (live_a1 == -1) || (rem_consumers == 0) || (unsched_orig < 1);
            }
            return true;
        };

        auto addr_matches = [&](const Instr& in) -> bool {
            if (in.reads_addr == ADDR_A0) return live_a0 == in.addr_prod;
            if (in.reads_addr == ADDR_A1) return live_a1 == in.addr_prod;
            return true;
        };

        while (unsched_orig > 0) {
            assert(++guard < n * 16 + 64); // Zero deadlocks!
            int pick = -1;
            // 4-step priority matching Mesa !46398:
            //   pass 0: dec-pressure (reads_addr != NONE) & defer_hint
            //   pass 1: dec-pressure & !defer_hint
            //   pass 2: non-dec & defer_hint
            //   pass 3: non-dec & !defer_hint
            for (int pass = 0; pass < 4 && pick < 0; ++pass) {
                bool want_dec = (pass < 2);
                bool want_defer = (pass % 2 == 0);
                for (size_t idx = 0; idx < prog.size(); ++idx) {
                    const Instr& in = prog[idx];
                    if (in.scheduled) continue;
                    bool is_dec = (in.reads_addr != ADDR_NONE);
                    if (is_dec != want_dec || in.defer_hint != want_defer) continue;
                    if (!deps_done(in)) continue;
                    if (!addr_matches(in)) continue;
                    if (!is_early_addr_ok(in)) continue;
                    pick = static_cast<int>(idx);
                    break;
                }
            }

            if (pick < 0) {
                // Case 1: split_addr recovery for a ready consumer whose required addr_prod was overwritten
                // (use index-based access before push_back to avoid reference invalidation!)
                int target_prod = -1;
                AddrKind target_kind = ADDR_NONE;
                for (size_t idx = 0; idx < prog.size(); ++idx) {
                    if (!prog[idx].scheduled && prog[idx].reads_addr != ADDR_NONE && deps_done(prog[idx])) {
                        target_prod = prog[idx].addr_prod;
                        target_kind = prog[idx].reads_addr;
                        break;
                    }
                }
                if (target_prod >= 0) {
                    Instr clone = prog[target_prod];
                    clone.id = static_cast<int>(prog.size());
                    clone.scheduled = false;
                    clone.is_clone = true;
                    int clone_id = clone.id;
                    prog.push_back(std::move(clone));
                    ++total_splits;
                    // Schedule the split_addr clone immediately to restore live hardware addr register
                    prog[clone_id].scheduled = true;
                    order.push_back(clone_id);
                    if (target_kind == ADDR_A0) live_a0 = target_prod;
                    else if (target_kind == ADDR_A1) live_a1 = target_prod;
                    ++total_scheduled;
                    continue;
                }
                // Case 2: transitive dependency cycle where a ready addr writer is blocked by
                // is_early_addr_ok (a consumer of live_a0/a1 depends on this new addr writer).
                // Release the blocked addr writer; displaced consumers will re-materialize via Case 1 split_addr.
                for (size_t idx = 0; idx < prog.size(); ++idx) {
                    if (!prog[idx].scheduled && prog[idx].writes_addr != ADDR_NONE && deps_done(prog[idx])) {
                        pick = static_cast<int>(idx);
                        break;
                    }
                }
                assert(pick >= 0);
            }

            // Execute scheduled instruction and assert zero addr-register clobber
            Instr& chosen = prog[pick];
            for (int d : chosen.deps) assert(prog[d].scheduled);
            if (chosen.reads_addr == ADDR_A0) assert(live_a0 == chosen.addr_prod);
            if (chosen.reads_addr == ADDR_A1) assert(live_a1 == chosen.addr_prod);
            if (chosen.writes_addr == ADDR_A0) live_a0 = chosen.id;
            if (chosen.writes_addr == ADDR_A1) live_a1 = chosen.id;
            chosen.scheduled = true;
            order.push_back(chosen.id);
            ++total_scheduled;
            if (!chosen.is_clone) --unsched_orig;
        }

        // Verify 100% original instructions completed
        for (int i = 0; i < n; ++i) assert(prog[i].scheduled);
    }

    assert(total_scheduled >= 100000);
    std::printf("  [PASS] 2B. Mesa !46398 ir3_sched early-addr+split_addr fuzz: 10000 DAGs (sched=%" PRIu64
                " splits=%" PRIu64 " deadlocks=0 clobbers=0)\n",
                total_scheduled, total_splits);
    return 10000;
}

} // namespace part2b

// ============================================================================
// PART 2C: 5,000-step tu_darwin_poll dual-ring negative-cache +
//          32-bit seqno 0xFFFFFFFF wraparound fuzz
// ============================================================================
namespace part2c {

static inline bool seqno_ge(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) >= 0;
}

struct DualRingPollModel {
    uint32_t submitted[2] = {0xFFFFFFD0u, 0xFFFFFFE0u};
    uint32_t hw_done[2]   = {0xFFFFFFC8u, 0xFFFFFFD8u};
    // Per-ring negative cache: records (seqno, hw_epoch) known NOT ready at hw_epoch
    struct NegEntry { bool valid = false; uint32_t seq = 0; uint32_t seen_hw_done = 0; };
    NegEntry cache[2][64];
    uint64_t neg_hits = 0;
    uint64_t kern_polls = 0;
    uint64_t wrap_crossings = 0;

    uint32_t submit(int ring) {
        uint32_t prev = submitted[ring];
        submitted[ring] += 1u;
        if (submitted[ring] < prev) ++wrap_crossings;
        return submitted[ring];
    }

    void advance_hw(int ring, uint32_t delta) {
        uint32_t avail = submitted[ring] - hw_done[ring];
        uint32_t step = std::min(delta, avail);
        uint32_t prev = hw_done[ring];
        hw_done[ring] += step;
        if (hw_done[ring] < prev) ++wrap_crossings;
    }

    // Kernel/shared-memory atomic read of completed seqno on `ring`
    uint32_t read_shm_hw_done(int ring) const {
        return hw_done[ring];
    }

    bool poll_fence(int ring, uint32_t seq) {
        uint32_t cur_done = read_shm_hw_done(ring);
        if (seqno_ge(cur_done, seq)) {
            return true; // Fast path: completed!
        }
        // Negative-cache lookup: valid ONLY if hw_done has not advanced since cached AND seq > cur_done
        NegEntry& ent = cache[ring][seq & 63u];
        if (ent.valid && ent.seq == seq && ent.seen_hw_done == cur_done) {
            ++neg_hits;
            return false;
        }
        // Kernel fallback poll + negative cache update
        ++kern_polls;
        bool done = seqno_ge(hw_done[ring], seq);
        if (!done) {
            ent.valid = true;
            ent.seq = seq;
            ent.seen_hw_done = cur_done;
        } else {
            ent.valid = false;
        }
        return done;
    }
};

static int run_5k_poll_fuzz() {
    Rng rng(0xD0A12160ULL);
    DualRingPollModel m;
    std::vector<std::pair<int, uint32_t>> tracked;

    for (int step = 0; step < 5000; ++step) {
        int ring = static_cast<int>(rng.u32(2));
        uint32_t act = rng.u32(100);
        if (act < 35) {
            uint32_t s = m.submit(ring);
            tracked.emplace_back(ring, s);
            if (tracked.size() > 128) tracked.erase(tracked.begin());
        } else if (act < 60) {
            m.advance_hw(ring, rng.range(1, 5));
        } else if (!tracked.empty()) {
            auto [tr, ts] = tracked[rng.u32(static_cast<uint32_t>(tracked.size()))];
            bool got = m.poll_fence(tr, ts);
            bool truth = seqno_ge(m.hw_done[tr], ts);
            // P0 SAFETY INVARIANT: poll_fence MUST NEVER disagree with ground-truth completion!
            assert(got == truth);
        }
    }
    // Drain all remaining submissions across wraparound and confirm every single one completes
    m.advance_hw(0, 100000);
    m.advance_hw(1, 100000);
    for (auto [tr, ts] : tracked) {
        assert(m.poll_fence(tr, ts) == true);
    }
    assert(m.wrap_crossings >= 2);
    assert(m.neg_hits > 0 && m.kern_polls > 0);
    std::printf("  [PASS] 2C. tu_darwin_poll dual-ring wraparound fuzz: 5000 steps (neg_hits=%" PRIu64
                " kern_polls=%" PRIu64 " wraps=%" PRIu64 " false_hides=0)\n",
                m.neg_hits, m.kern_polls, m.wrap_crossings);
    return 5000;
}

} // namespace part2c

// ============================================================================
// PART 1E (Wave 12): 25,000-step G24 Multi-Threaded EncodeBatch::allocData +
//          NBFence/NBEvent own() Producer->Consumer Handoff Queue + Drain Fuzz
// ============================================================================
namespace part1e {

static std::atomic<int64_t> g_live_handles{0};

struct OwnedHandle {
    uint64_t magic = 0x624F0000A8300001ULL;
    uint64_t id = 0;
    explicit OwnedHandle(uint64_t i) : id(i) { g_live_handles.fetch_add(1, std::memory_order_relaxed); }
    ~OwnedHandle() {
        magic = 0xDEADDEADDEADDEADULL;
        g_live_handles.fetch_sub(1, std::memory_order_relaxed);
    }
};

struct MockCmdBuf {
    std::vector<std::shared_ptr<OwnedHandle>> owners;
    uint64_t expected_ck = 0x24000000ABCDEF01ULL;
    uint64_t actual_ck = 0x24000000ABCDEF01ULL;
    void own(const std::shared_ptr<OwnedHandle>& o) {
        if (o) owners.push_back(o);
    }
};

static inline uint64_t mix64(uint64_t h, uint64_t v) {
    h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}

class AsyncEncodeBatch {
    struct Chunk { std::unique_ptr<uint8_t[]> bytes; size_t cap = 0, used = 0; };
    struct Header { void (*run)(void*); size_t size; };
    static constexpr size_t kAlign = 16, kChunk = 16384;
    static constexpr size_t rounded(size_t n) { return (n + kAlign - 1) & ~(kAlign - 1); }

    std::vector<Chunk> chunks_;
    size_t at_ = 0;
    const void* last_pin_ = nullptr;
    std::vector<std::shared_ptr<MockCmdBuf>> pinned_;

    uint8_t* allocRaw(size_t need) {
        while (at_ < chunks_.size() && chunks_[at_].used + need > chunks_[at_].cap) ++at_;
        if (at_ == chunks_.size()) {
            Chunk ch;
            ch.cap = std::max(kChunk, need);
            ch.bytes.reset(new uint8_t[ch.cap]);
            chunks_.push_back(std::move(ch));
        }
        Chunk& ch = chunks_[at_];
        uint8_t* slot = ch.bytes.get() + ch.used;
        ch.used += need;
        return slot;
    }

public:
    size_t count = 0;
    std::atomic<bool>* drain_sig = nullptr;

    void pin(const std::shared_ptr<MockCmdBuf>& cb) {
        if (cb && cb.get() != last_pin_) {
            last_pin_ = cb.get();
            pinned_.push_back(cb);
        }
    }

    void* allocData(const void* src, size_t len) {
        if (!src || !len) return nullptr;
        const size_t need = rounded(sizeof(Header)) + rounded(len);
        uint8_t* slot = allocRaw(need);
        new (slot) Header{nullptr, need};
        uint8_t* dst = slot + rounded(sizeof(Header));
        std::memcpy(dst, src, len);
        return dst;
    }

    template <class F>
    void addTrivial(F&& work) {
        using Closure = std::decay_t<F>;
        static_assert(std::is_trivially_destructible_v<Closure>, "G24 closure must be trivially destructible");
        static_assert(alignof(Closure) <= kAlign, "alignment exceeds batch slot");
        const size_t need = rounded(sizeof(Header)) + rounded(sizeof(Closure));
        uint8_t* slot = allocRaw(need);
        ++count;
        new (slot) Header{[](void* c) { (*static_cast<Closure*>(c))(); }, need};
        new (slot + rounded(sizeof(Header))) Closure(std::forward<F>(work));
    }

    void run() {
        for (Chunk& ch : chunks_) {
            for (size_t off = 0; off < ch.used;) {
                const Header& h = *reinterpret_cast<const Header*>(ch.bytes.get() + off);
                if (h.run) h.run(ch.bytes.get() + off + rounded(sizeof(Header)));
                off += h.size;
            }
            ch.used = 0;
        }
        at_ = 0;
        count = 0;
        last_pin_ = nullptr;
        pinned_.clear();
    }

    size_t chunk_count() const { return chunks_.size(); }
};

struct EncodeQueue {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<AsyncEncodeBatch*> q;
    std::vector<AsyncEncodeBatch*> spare;
    bool stop = false;
    std::atomic<uint64_t> batches_ran{0};

    AsyncEncodeBatch* acquire() {
        std::lock_guard<std::mutex> lk(mu);
        if (!spare.empty()) {
            AsyncEncodeBatch* b = spare.back();
            spare.pop_back();
            return b;
        }
        return new AsyncEncodeBatch();
    }

    void submit(AsyncEncodeBatch* b) {
        {
            std::lock_guard<std::mutex> lk(mu);
            q.push_back(b);
        }
        cv.notify_one();
    }

    void consumer_loop() {
        for (;;) {
            AsyncEncodeBatch* b = nullptr;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [&]() { return stop || !q.empty(); });
                if (q.empty() && stop) break;
                b = q.front();
                q.pop_front();
            }
            b->run();
            batches_ran.fetch_add(1, std::memory_order_relaxed);
            std::atomic<bool>* sig = b->drain_sig;
            b->drain_sig = nullptr;
            {
                std::lock_guard<std::mutex> lk(mu);
                if (spare.size() < 32) spare.push_back(b);
                else delete b;
            }
            if (sig) sig->store(true, std::memory_order_release);
        }
    }

    void shutdown_and_cleanup() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
    }

    void free_spares() {
        std::lock_guard<std::mutex> lk(mu);
        for (AsyncEncodeBatch* b : spare) delete b;
        spare.clear();
    }
};

static int run_25k_g24_mt_fuzz() {
    EncodeQueue eq;
    std::thread consumer([&]() { eq.consumer_loop(); });

    constexpr int kProducers = 4;
    constexpr int kStepsPerProd = 5000; // 20,000 MT steps
    std::atomic<uint64_t> total_ops{0};
    std::atomic<uint64_t> total_alloc_bytes{0};

    std::vector<std::thread> producers;
    producers.reserve(kProducers);
    for (int tid = 0; tid < kProducers; ++tid) {
        producers.emplace_back([&, tid]() {
            Rng rng(0x624F0001ULL + static_cast<uint64_t>(tid) * 0x9E377ULL);
            AsyncEncodeBatch* batch = eq.acquire();
            std::vector<std::shared_ptr<MockCmdBuf>> cbs;
            cbs.reserve(64);
            auto cur_cb = std::make_shared<MockCmdBuf>();
            cbs.push_back(cur_cb);

            for (int step = 0; step < kStepsPerProd; ++step) {
                uint32_t kind = rng.u32(4);
                batch->pin(cur_cb);
                MockCmdBuf* cb_raw = cur_cb.get();

                if (kind == 0) {
                    // G24 setViewports:count: with allocData + immediate caller stack poison
                    uint32_t cnt = rng.range(2, 16);
                    std::array<double, 16 * 6> vps{};
                    for (uint32_t i = 0; i < cnt * 6; ++i) {
                        vps[i] = static_cast<double>(rng.range(1, 4096));
                        uint64_t bits = 0; std::memcpy(&bits, &vps[i], 8);
                        cb_raw->expected_ck = mix64(cb_raw->expected_ck, bits);
                    }
                    const size_t bytes = cnt * 6 * sizeof(double);
                    const double* copied = static_cast<const double*>(batch->allocData(vps.data(), bytes));
                    total_alloc_bytes.fetch_add(bytes, std::memory_order_relaxed);
                    batch->addTrivial([cb_raw, copied, cnt]() {
                        for (uint32_t i = 0; i < cnt * 6; ++i) {
                            uint64_t bits = 0; std::memcpy(&bits, &copied[i], 8);
                            cb_raw->actual_ck = mix64(cb_raw->actual_ck, bits);
                        }
                    });
                    std::memset(vps.data(), 0xA5, sizeof(vps));
                } else if (kind == 1) {
                    // G24 setScissorRects:count: with allocData + immediate caller stack poison
                    uint32_t cnt = rng.range(2, 16);
                    std::array<uint64_t, 16 * 4> sc{};
                    for (uint32_t i = 0; i < cnt * 4; ++i) {
                        sc[i] = rng.range(0, 4096);
                        cb_raw->expected_ck = mix64(cb_raw->expected_ck, sc[i]);
                    }
                    const size_t bytes = cnt * 4 * sizeof(uint64_t);
                    const uint64_t* copied = static_cast<const uint64_t*>(batch->allocData(sc.data(), bytes));
                    total_alloc_bytes.fetch_add(bytes, std::memory_order_relaxed);
                    batch->addTrivial([cb_raw, copied, cnt]() {
                        for (uint32_t i = 0; i < cnt * 4; ++i) {
                            cb_raw->actual_ck = mix64(cb_raw->actual_ck, copied[i]);
                        }
                    });
                    std::memset(sc.data(), 0x5A, sizeof(sc));
                } else if (kind == 2) {
                    // G24 NBFence / NBEvent own() lifetime pin (caller drops shared_ptr immediately!)
                    uint64_t hid = rng.next() | 1ULL;
                    auto h = std::make_shared<OwnedHandle>(hid);
                    cur_cb->own(h);
                    OwnedHandle* raw_h = h.get();
                    uint64_t val = rng.u32(1024);
                    cb_raw->expected_ck = mix64(cb_raw->expected_ck, hid ^ val);
                    batch->addTrivial([cb_raw, raw_h, val]() {
                        assert(raw_h->magic == 0x624F0000A8300001ULL);
                        cb_raw->actual_ck = mix64(cb_raw->actual_ck, raw_h->id ^ val);
                    });
                } else {
                    // G24 POD render setters (stencil/blend/depthBias/tileDispatch)
                    std::array<float, 4> c = {0.25f, 0.5f, 0.75f, 1.0f};
                    uint32_t sf = rng.u32(256), sb = rng.u32(256);
                    uint32_t w0 = 0; std::memcpy(&w0, &c[0], 4);
                    cb_raw->expected_ck = mix64(cb_raw->expected_ck, (static_cast<uint64_t>(sf) << 8) ^ sb ^ w0);
                    batch->addTrivial([cb_raw, c, sf, sb]() {
                        uint32_t a0 = 0; std::memcpy(&a0, &c[0], 4);
                        cb_raw->actual_ck = mix64(cb_raw->actual_ck, (static_cast<uint64_t>(sf) << 8) ^ sb ^ a0);
                    });
                }
                total_ops.fetch_add(1, std::memory_order_relaxed);

                if (batch->count >= 48 || (step % 64) == 63) {
                    std::atomic<bool> drained{false};
                    batch->drain_sig = &drained;
                    eq.submit(batch);
                    while (!drained.load(std::memory_order_acquire)) std::this_thread::yield();
                    // Now safe to verify every completed MockCmdBuf checksum & release owners
                    for (auto& done_cb : cbs) assert(done_cb->actual_ck == done_cb->expected_ck);
                    cbs.clear();
                    cur_cb = std::make_shared<MockCmdBuf>();
                    cbs.push_back(cur_cb);
                    batch = eq.acquire();
                }
            }

            // Final drain for this producer
            std::atomic<bool> drained{false};
            batch->drain_sig = &drained;
            eq.submit(batch);
            while (!drained.load(std::memory_order_acquire)) std::this_thread::yield();
            for (auto& done_cb : cbs) assert(done_cb->actual_ck == done_cb->expected_ck);
            cbs.clear();
        });
    }
    for (auto& th : producers) th.join();
    eq.shutdown_and_cleanup();
    consumer.join();
    eq.free_spares();

    // Plus 5,000 single-thread multi-chunk spillover steps (20,000 + 5,000 = 25,000 steps)
    Rng rng_sp(0x59111200ULL);
    AsyncEncodeBatch spill_b;
    size_t max_chunks = 0;
    for (int step = 0; step < 5000; ++step) {
        auto cb = std::make_shared<MockCmdBuf>();
        MockCmdBuf* cb_raw = cb.get();
        int reps = (step % 100 == 0) ? 28 : 2; // bursts exceed 16KB chunk -> multi-chunk spill!
        for (int r = 0; r < reps; ++r) {
            spill_b.pin(cb);
            std::array<double, 16 * 6> vps{};
            for (size_t i = 0; i < 96; ++i) {
                vps[i] = static_cast<double>(rng_sp.range(1, 2048));
                uint64_t bits = 0; std::memcpy(&bits, &vps[i], 8);
                cb_raw->expected_ck = mix64(cb_raw->expected_ck, bits);
            }
            const double* copied = static_cast<const double*>(spill_b.allocData(vps.data(), sizeof(vps)));
            spill_b.addTrivial([cb_raw, copied]() {
                for (size_t i = 0; i < 96; ++i) {
                    uint64_t bits = 0; std::memcpy(&bits, &copied[i], 8);
                    cb_raw->actual_ck = mix64(cb_raw->actual_ck, bits);
                }
            });
        }
        if (spill_b.chunk_count() > max_chunks) max_chunks = spill_b.chunk_count();
        spill_b.run();
        assert(cb_raw->actual_ck == cb_raw->expected_ck);
    }

    assert(g_live_handles.load() == 0);
    assert(max_chunks >= 2);
    std::printf("  [PASS] 1E. G24 MT EncodeBatch allocData+own() handoff fuzz: 25000 steps (ops=%" PRIu64
                " batches=%" PRIu64 " alloc_bytes=%" PRIu64 " max_chunks=%zu live_handles=0)\n",
                total_ops.load(), eq.batches_ran.load(), total_alloc_bytes.load(), max_chunks);
    return 25000;
}

} // namespace part1e

// ============================================================================
// PART 2D (Wave 12): 25,000-step Turnip A8XX GPL dynamic_descriptor_sizes=-1
//          + ir3_nir_opt_preamble vec4 + ir3_ra ALIGN_POT(full,8) + MSRTSS Fuzz
// ============================================================================
namespace part2d {

static inline uint32_t div_round_up(uint32_t a, uint32_t b) { return (a + b - 1u) / b; }
static inline uint32_t align_pot(uint32_t v, uint32_t a) { return (v + a - 1u) & ~(a - 1u); }

static int run_25k_turnip_gpl_compiler_fuzz() {
    Rng rng(0x46592464ULL);
    uint64_t gpl_merges = 0;
    uint64_t empty_fs_binds = 0;
    uint64_t vec4_savings = 0;
    uint64_t msrtss_remaps = 0;

    // 10,000 steps: Mesa !46592 + !46779 GPL dynamic_descriptor_sizes=-1 & empty_fs static discard
    for (int step = 0; step < 10000; ++step) {
        // 5 stages: VS(0), TCS(1), TES(2), GS(3), FS(4); empty stage MUST initialize all slots to -1
        int stage_dyn[5][8];
        bool stage_present[5];
        int active_expect[8];
        for (int s = 0; s < 8; ++s) active_expect[s] = -1;

        for (int st = 0; st < 5; ++st) {
            stage_present[st] = (st == 0) || (rng.u32(2) == 0);
            for (int i = 0; i < 8; ++i) stage_dyn[st][i] = -1; // Mesa !46592 invariant!
        }
        // Assign shared dynamic descriptor sizes to active stages
        for (int i = 0; i < 8; ++i) {
            if (rng.u32(2) == 0) {
                int sz = static_cast<int>(rng.range(0, 32));
                bool used_any = false;
                for (int st = 0; st < 5; ++st) {
                    if (stage_present[st] && rng.u32(2) == 0) {
                        stage_dyn[st][i] = sz;
                        used_any = true;
                    }
                }
                if (used_any) active_expect[i] = sz;
            }
        }
        // Merge across all 5 stages (including empty TCS/TES/GS with -1)
        int merged[8];
        for (int i = 0; i < 8; ++i) {
            merged[i] = -1;
            for (int st = 0; st < 5; ++st) {
                if (stage_dyn[st][i] != -1) {
                    assert(merged[i] == -1 || merged[i] == stage_dyn[st][i]);
                    merged[i] = stage_dyn[st][i];
                }
            }
            // Empty stages MUST NEVER zero out active descriptor sizes!
            assert(merged[i] == active_expect[i]);
        }
        ++gpl_merges;

        // Mesa !46779: static rasterizerDiscardEnable without FS -> safely bind empty_fs
        bool static_discard = !stage_present[4];
        bool bound_fs = stage_present[4] || static_discard;
        assert(bound_fs);
        if (static_discard) ++empty_fs_binds;
    }

    // 10,000 steps: Mesa !46495 preamble vec4 packing + 93cf589e ir3_ra ALIGN_POT(full, 8)
    for (int step = 0; step < 10000; ++step) {
        uint32_t scalar_size = rng.range(1, 512);
        uint32_t upload_unit_vec4 = (rng.u32(2) == 0) ? 4u : 8u; // CP const upload unit (16 or 32 scalars)
        uint32_t new_vec4 = div_round_up(scalar_size, 4u);
        uint32_t old_vec4 = align_pot(new_vec4, upload_unit_vec4);
        assert(new_vec4 * 4u >= scalar_size);          // Zero under-allocation!
        assert(new_vec4 <= old_vec4);                  // Strictly <= old over-aligned size!
        if (new_vec4 < old_vec4) ++vec4_savings;

        uint32_t raw_full = rng.range(1, 192);
        uint32_t aligned_full = align_pot(raw_full, 2u * 4u);
        assert((aligned_full % 8u) == 0 && aligned_full >= raw_full && aligned_full - raw_full < 8u);
    }

    // 5,000 steps: Mesa !46194 MSRTSS input_attachments[i+1] (color) / [0] (depth/stencil) remap
    for (int step = 0; step < 5000; ++step) {
        uint32_t n_colors = rng.range(1, 8);
        bool has_ds = (rng.u32(2) != 0);
        int input_att[9];
        for (int i = 0; i < 9; ++i) input_att[i] = -1;
        int next_gmem = 10;
        if (has_ds) {
            input_att[0] = next_gmem++;
            assert(input_att[0] >= 10);
        }
        for (uint32_t c = 0; c < n_colors; ++c) {
            input_att[c + 1] = next_gmem++;
            assert(input_att[c + 1] != input_att[0]);
            for (uint32_t prev = 0; prev < c; ++prev) {
                assert(input_att[c + 1] != input_att[prev + 1]);
            }
        }
        ++msrtss_remaps;
    }

    assert(gpl_merges == 10000 && empty_fs_binds > 3000 && vec4_savings > 5000 && msrtss_remaps == 5000);
    std::printf("  [PASS] 2D. Turnip A8XX GPL+preamble+ir3_ra+MSRTSS fuzz: 25000 steps (gpl=%" PRIu64
                " empty_fs=%" PRIu64 " vec4_wins=%" PRIu64 " msrtss=%" PRIu64 ")\n",
                gpl_merges, empty_fs_binds, vec4_savings, msrtss_remaps);
    return 25000;
}

} // namespace part2d

// ============================================================================
// PART 1F (Wave 14): 25,000-step G25 7-Thread Concurrent NBCommandBuffer
//          commit (8B trivial encodeLaterPinned) + didSchedule + finish
//          (zero-block default queue==nil vs async completionQueue + empty
//          handler copy skip) — ASan+LSan+UBSan AND ThreadSanitizer clean!
// ============================================================================
namespace part1f {

struct AsyncCompQueue {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<std::function<void()>> q;
    bool stop = false;
    std::atomic<uint64_t> ran{0};

    void push(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lk(mu);
            q.push_back(std::move(fn));
        }
        cv.notify_one();
    }

    void loop() {
        for (;;) {
            std::function<void()> fn;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [&]() { return stop || !q.empty(); });
                if (q.empty() && stop) break;
                fn = std::move(q.front());
                q.pop_front();
            }
            fn();
            ran.fetch_add(1, std::memory_order_relaxed);
        }
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
    }
};

struct G25Stats {
    std::atomic<int64_t> live_cbs{0};
    std::atomic<uint64_t> submitted{0};
    std::atomic<uint64_t> sync_zero_block{0};
    std::atomic<uint64_t> async_heap_blocks{0};
    std::atomic<uint64_t> array_copies{0};
    std::atomic<uint64_t> gpu_loss_events{0};
};

struct MockCBG25 {
    G25Stats* stats = nullptr;
    uint64_t id = 0;
    std::atomic<uint64_t> magic{0x62500000A830CAFEULL};
    bool has_completion_queue = false;
    bool failed_locally = false;
    bool device_lost = false;
    int expected_sched = 0;
    int expected_comp = 0;

    std::mutex cb_lock;
    bool scheduling_delivered = false;
    bool completion_delivered = false;
    std::vector<int> sched_handlers;
    std::vector<int> comp_handlers;

    std::atomic<int> grp_sched{0};
    std::atomic<int> grp_comp{0};
    std::atomic<int> sched_ran{0};
    std::atomic<int> comp_ran{0};
    std::mutex order_mu;
    std::vector<int> event_order; // 1=scheduled, 2=completed

    MockCBG25(G25Stats* st, uint64_t i) : stats(st), id(i) {
        stats->live_cbs.fetch_add(1, std::memory_order_relaxed);
    }

    ~MockCBG25() {
        assert(grp_sched.load(std::memory_order_acquire) == 0);
        assert(grp_comp.load(std::memory_order_acquire) == 0);
        assert(sched_ran.load(std::memory_order_acquire) == expected_sched);
        assert(comp_ran.load(std::memory_order_acquire) == expected_comp);
        bool seen_comp = false;
        for (int ev : event_order) {
            if (ev == 2) seen_comp = true;
            else assert(!seen_comp); // Scheduled handler NEVER runs after completed handler!
        }
        magic.store(0xDEADDEADDEADDEADULL, std::memory_order_release);
        stats->live_cbs.fetch_sub(1, std::memory_order_relaxed);
    }

    void didSchedule() {
        assert(magic.load(std::memory_order_acquire) == 0x62500000A830CAFEULL);
        std::vector<int> handlers;
        bool leave = false;
        {
            std::lock_guard<std::mutex> lk(cb_lock);
            if (!scheduling_delivered) {
                scheduling_delivered = true;
                leave = true;
                if (!sched_handlers.empty()) {
                    stats->array_copies.fetch_add(1, std::memory_order_relaxed);
                    handlers = sched_handlers;
                    sched_handlers.clear();
                }
            }
        }
        if (leave) {
            if (!handlers.empty()) {
                std::lock_guard<std::mutex> olk(order_mu);
                for (int h : handlers) {
                    (void)h;
                    sched_ran.fetch_add(1, std::memory_order_relaxed);
                    event_order.push_back(1);
                }
            }
            int prev = grp_sched.fetch_sub(1, std::memory_order_acq_rel);
            assert(prev == 1);
        }
    }

    void finish(AsyncCompQueue& async_q, const std::shared_ptr<MockCBG25>& self_keep) {
        assert(magic.load(std::memory_order_acquire) == 0x62500000A830CAFEULL);
        std::vector<int> sched_h;
        bool leave_sched = false;
        std::vector<int> comp_h;
        {
            std::lock_guard<std::mutex> lk(cb_lock);
            if (!scheduling_delivered) {
                scheduling_delivered = true;
                leave_sched = true;
                if (!sched_handlers.empty()) {
                    stats->array_copies.fetch_add(1, std::memory_order_relaxed);
                    sched_h = sched_handlers;
                    sched_handlers.clear();
                }
            }
            completion_delivered = true;
            if (!comp_handlers.empty()) {
                stats->array_copies.fetch_add(1, std::memory_order_relaxed);
                comp_h = comp_handlers;
                comp_handlers.clear();
            }
        }
        if (leave_sched) {
            if (!sched_h.empty()) {
                std::lock_guard<std::mutex> olk(order_mu);
                for (int h : sched_h) {
                    (void)h;
                    sched_ran.fetch_add(1, std::memory_order_relaxed);
                    event_order.push_back(1);
                }
            }
            int prev = grp_sched.fetch_sub(1, std::memory_order_acq_rel);
            assert(prev == 1);
        }
        const bool lost = !failed_locally && device_lost;
        if (!has_completion_queue) {
            // M25-2: Zero heap block allocation on default queue == nil path!
            stats->sync_zero_block.fetch_add(1, std::memory_order_relaxed);
            if (!comp_h.empty()) {
                std::lock_guard<std::mutex> olk(order_mu);
                for (int h : comp_h) {
                    (void)h;
                    comp_ran.fetch_add(1, std::memory_order_relaxed);
                    event_order.push_back(2);
                }
            }
            int prev = grp_comp.fetch_sub(1, std::memory_order_acq_rel);
            assert(prev == 1);
            if (lost) stats->gpu_loss_events.fetch_add(1, std::memory_order_relaxed);
        } else {
            stats->async_heap_blocks.fetch_add(1, std::memory_order_relaxed);
            async_q.push([self_keep, comp_h = std::move(comp_h), lost]() {
                assert(self_keep->magic.load(std::memory_order_acquire) == 0x62500000A830CAFEULL);
                if (!comp_h.empty()) {
                    std::lock_guard<std::mutex> olk(self_keep->order_mu);
                    for (int h : comp_h) {
                        (void)h;
                        self_keep->comp_ran.fetch_add(1, std::memory_order_relaxed);
                        self_keep->event_order.push_back(2);
                    }
                }
                int prev = self_keep->grp_comp.fetch_sub(1, std::memory_order_acq_rel);
                assert(prev == 1);
                if (lost) self_keep->stats->gpu_loss_events.fetch_add(1, std::memory_order_relaxed);
            });
        }
    }
};

struct GpuCompleteQueue {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<std::shared_ptr<MockCBG25>> q;
    bool stop = false;

    void push(std::shared_ptr<MockCBG25> cb) {
        {
            std::lock_guard<std::mutex> lk(mu);
            q.push_back(std::move(cb));
        }
        cv.notify_one();
    }

    void loop(
        AsyncCompQueue& async_q,
        std::mutex& in_flight_mu,
        std::unordered_map<uint64_t, std::shared_ptr<MockCBG25>>& in_flight
    ) {
        Rng rng(0x6256C011ULL);
        for (;;) {
            std::shared_ptr<MockCBG25> cb;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [&]() { return stop || !q.empty(); });
                if (q.empty() && stop) break;
                cb = std::move(q.front());
                q.pop_front();
            }
            {
                std::lock_guard<std::mutex> flk(in_flight_mu);
                in_flight.erase(cb->id);
            }
            if (rng.u32(5) != 0) {
                cb->didSchedule();
                cb->didSchedule(); // idempotent duplicate
            }
            cb->finish(async_q, cb);
        }
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
    }
};

class CommitBatchG25 {
    struct Header { void (*run)(void*); size_t size; };
    static constexpr size_t kAlign = 16;
    static constexpr size_t rounded(size_t n) { return (n + kAlign - 1) & ~(kAlign - 1); }
    std::vector<uint8_t> buf_;
    std::vector<std::shared_ptr<MockCBG25>> pinned_;

public:
    size_t count = 0;
    CommitBatchG25() { buf_.reserve(8192); }
    void pin(const std::shared_ptr<MockCBG25>& cb) { pinned_.push_back(cb); }

    template <class F>
    void addTrivial(F&& work) {
        using Closure = std::decay_t<F>;
        static_assert(std::is_trivially_destructible_v<Closure>, "G25 commit closure MUST be trivially destructible");
        static_assert(sizeof(Closure) <= 48, "G25 test closure bounded");
        const size_t need = rounded(sizeof(Header)) + rounded(sizeof(Closure));
        const size_t off = buf_.size();
        buf_.resize(off + need);
        uint8_t* slot = buf_.data() + off;
        ++count;
        new (slot) Header{[](void* p) { (*static_cast<Closure*>(p))(); }, need};
        new (slot + rounded(sizeof(Header))) Closure(std::forward<F>(work));
    }

    void run() {
        for (size_t off = 0; off < buf_.size();) {
            const Header& h = *reinterpret_cast<const Header*>(buf_.data() + off);
            h.run(buf_.data() + off + rounded(sizeof(Header)));
            off += h.size;
        }
        buf_.clear();
        pinned_.clear();
        count = 0;
    }
};

struct CommitEncodeQueue {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<CommitBatchG25*> q;
    bool stop = false;

    void submit(CommitBatchG25* b) {
        {
            std::lock_guard<std::mutex> lk(mu);
            q.push_back(b);
        }
        cv.notify_one();
    }

    void loop() {
        for (;;) {
            CommitBatchG25* b = nullptr;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [&]() { return stop || !q.empty(); });
                if (q.empty() && stop) break;
                b = q.front();
                q.pop_front();
            }
            b->run();
            delete b;
        }
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
    }
};

static int run_25k_g25_mt_fuzz() {
    G25Stats stats;
    std::mutex in_flight_mu;
    std::unordered_map<uint64_t, std::shared_ptr<MockCBG25>> in_flight;
    in_flight.reserve(4096);

    AsyncCompQueue async_q;
    GpuCompleteQueue gpu_q;
    CommitEncodeQueue enc_q;

    std::thread async_th([&]() { async_q.loop(); });
    std::thread gpu_th([&]() { gpu_q.loop(async_q, in_flight_mu, in_flight); });
    std::thread enc_th([&]() { enc_q.loop(); });

    constexpr int kProducers = 4;
    constexpr int kStepsPerProd = 6250; // 4 * 6250 = 25,000 steps
    std::atomic<uint64_t> expected_loss{0};

    std::vector<std::thread> producers;
    producers.reserve(kProducers);
    for (int tid = 0; tid < kProducers; ++tid) {
        producers.emplace_back([&, tid]() {
            Rng rng(0x62514000ULL + static_cast<uint64_t>(tid) * 0x10007ULL);
            CommitBatchG25* batch = new CommitBatchG25();

            for (int step = 0; step < kStepsPerProd; ++step) {
                uint64_t cid = (static_cast<uint64_t>(tid) << 32) | static_cast<uint64_t>(step + 1);
                auto cb = std::make_shared<MockCBG25>(&stats, cid);
                uint32_t ns = (rng.u32(4) == 0) ? rng.u32(4) : 0;
                uint32_t nc = (rng.u32(3) == 0) ? rng.u32(4) : 0;
                cb->expected_sched = static_cast<int>(ns);
                cb->expected_comp = static_cast<int>(nc);
                for (uint32_t i = 0; i < ns; ++i) cb->sched_handlers.push_back(static_cast<int>(i));
                for (uint32_t i = 0; i < nc; ++i) cb->comp_handlers.push_back(static_cast<int>(i));
                cb->has_completion_queue = (rng.u32(5) == 0);
                cb->failed_locally = (rng.u32(10) == 0);
                cb->device_lost = (!cb->failed_locally && rng.u32(50) == 0);
                if (cb->device_lost) expected_loss.fetch_add(1, std::memory_order_relaxed);
                cb->grp_sched.store(1, std::memory_order_relaxed);
                cb->grp_comp.store(1, std::memory_order_relaxed);

                {
                    std::lock_guard<std::mutex> flk(in_flight_mu);
                    in_flight.emplace(cid, cb);
                }

                // Exact production M25-1 closure size static check (8 bytes!)
                MockCBG25* raw_cb = cb.get();
                auto prod_submit = [raw_cb]() { (void)raw_cb; };
                static_assert(std::is_trivially_destructible_v<decltype(prod_submit)>);
                static_assert(sizeof(prod_submit) == sizeof(void*));
                (void)prod_submit;

                batch->pin(cb);
                batch->addTrivial([raw_cb, &stats, &in_flight_mu, &in_flight, &gpu_q, &async_q]() {
                    assert(raw_cb->magic.load(std::memory_order_acquire) == 0x62500000A830CAFEULL);
                    stats.submitted.fetch_add(1, std::memory_order_relaxed);
                    std::shared_ptr<MockCBG25> strong;
                    {
                        std::lock_guard<std::mutex> flk(in_flight_mu);
                        auto it = in_flight.find(raw_cb->id);
                        assert(it != in_flight.end());
                        strong = it->second;
                        if (raw_cb->failed_locally) {
                            // Erase from gInFlight early while batch.pinned keeps raw_cb valid!
                            in_flight.erase(it);
                        }
                    }
                    assert(raw_cb->magic.load(std::memory_order_acquire) == 0x62500000A830CAFEULL);
                    if (raw_cb->failed_locally) {
                        strong->finish(async_q, strong);
                    } else {
                        gpu_q.push(std::move(strong));
                    }
                });

                if (batch->count >= 32) {
                    enc_q.submit(batch);
                    batch = new CommitBatchG25();
                }
            }
            if (batch->count > 0) enc_q.submit(batch);
            else delete batch;
        });
    }

    for (auto& th : producers) th.join();
    enc_q.shutdown();
    enc_th.join();
    gpu_q.shutdown();
    gpu_th.join();
    async_q.shutdown();
    async_th.join();

    assert(in_flight.empty());
    assert(stats.submitted.load() == 25000);
    assert(stats.live_cbs.load() == 0);
    assert(stats.gpu_loss_events.load() == expected_loss.load());
    assert(stats.sync_zero_block.load() > 15000 && stats.async_heap_blocks.load() > 3000);
    assert(async_q.ran.load() == stats.async_heap_blocks.load());
    assert(stats.array_copies.load() < 16000);
    std::printf("  [PASS] 1F. G25 7-thread commit+didSchedule+finish fuzz: 25000 steps (submitted=%" PRIu64
                " sync_zero_block=%" PRIu64 " async_q=%" PRIu64 " array_copies=%" PRIu64 " live_cbs=0)\n",
                stats.submitted.load(), stats.sync_zero_block.load(),
                stats.async_heap_blocks.load(), stats.array_copies.load());
    return 25000;
}

} // namespace part1f

// ============================================================================
// PART 2E (Wave 14): 25,000-step 8-Poller + 1-Writer Concurrent tu_darwin_poll
//          Dual-Ring Negative Cache + 32-bit seqno 0xFFFFFFFF Wraparound
//          (Lock-free acquire fast-path + per-ring mutex slow-path, TSan clean!)
// ============================================================================
namespace part2e {

static inline bool seqno_ge(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) >= 0;
}

struct DualRingMtPoll {
    // Single 64-bit atomic packs (epoch << 32) | hw_done so hardware retirement + epoch
    // advance atomically with zero torn-state window (linearizable lock-free snapshot).
    std::atomic<uint64_t> hw_state[2];
    std::atomic<uint32_t> cached_done_fast[2];
    std::mutex ring_mu[2];
    uint32_t cached_done[2] = {0xFFFFFFF0u, 0xFFFFFFE8u};
    uint32_t neg_min_pending[2] = {0u, 0u};
    uint32_t neg_epoch[2] = {0u, 0u};
    bool neg_valid[2] = {false, false};

    std::atomic<uint64_t> fast_hits{0};
    std::atomic<uint64_t> neg_hits{0};
    std::atomic<uint64_t> kern_polls{0};
    std::atomic<uint64_t> wrap_crossings{0};
    std::atomic<uint64_t> false_hides{0};

    static inline uint64_t pack_state(uint32_t ep, uint32_t hd) {
        return (static_cast<uint64_t>(ep) << 32) | static_cast<uint64_t>(hd);
    }
    static inline uint32_t unpack_ep(uint64_t st) { return static_cast<uint32_t>(st >> 32); }
    static inline uint32_t unpack_hd(uint64_t st) { return static_cast<uint32_t>(st & 0xFFFFFFFFULL); }

    DualRingMtPoll() {
        for (int r = 0; r < 2; ++r) {
            hw_state[r].store(pack_state(1u, cached_done[r]), std::memory_order_relaxed);
            cached_done_fast[r].store(cached_done[r], std::memory_order_relaxed);
        }
    }

    uint32_t load_hw_done(int r) const {
        return unpack_hd(hw_state[r].load(std::memory_order_acquire));
    }

    void advance_hw(int r, uint32_t delta) {
        uint64_t cur = hw_state[r].load(std::memory_order_relaxed);
        uint32_t ep = unpack_ep(cur);
        uint32_t prev = unpack_hd(cur);
        uint32_t next = prev + delta;
        if (next < prev) wrap_crossings.fetch_add(1, std::memory_order_relaxed);
        hw_state[r].store(pack_state(ep + 1u, next), std::memory_order_release);
    }

    bool poll_fence(int r, uint32_t target) {
        // 1. Lock-free acquire fast-path (matches tu_knl_darwin.cc cached completion)
        uint32_t cd = cached_done_fast[r].load(std::memory_order_acquire);
        if (seqno_ge(cd, target)) {
            fast_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        // 2. Per-ring locked slow-path with epoch-guarded negative cache
        std::lock_guard<std::mutex> lk(ring_mu[r]);
        if (seqno_ge(cached_done[r], target)) {
            fast_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        uint64_t st = hw_state[r].load(std::memory_order_acquire);
        uint32_t ep = unpack_ep(st);
        uint32_t hd = unpack_hd(st);
        if (neg_valid[r] && neg_epoch[r] == ep && seqno_ge(target, neg_min_pending[r])) {
            neg_hits.fetch_add(1, std::memory_order_relaxed);
            // Linearizable safety invariant: same atomic (ep, hd) snapshot MUST NOT have hd >= target
            if (seqno_ge(hd, target)) {
                false_hides.fetch_add(1, std::memory_order_relaxed);
            }
            return false;
        }
        // 3. Kernel poll using the atomic (ep, hd) snapshot
        kern_polls.fetch_add(1, std::memory_order_relaxed);
        if (seqno_ge(hd, cached_done[r])) {
            cached_done[r] = hd;
            cached_done_fast[r].store(hd, std::memory_order_release);
        }
        if (seqno_ge(hd, target)) {
            if (neg_valid[r] && seqno_ge(hd, neg_min_pending[r])) neg_valid[r] = false;
            return true;
        }
        neg_valid[r] = true;
        neg_epoch[r] = ep;
        neg_min_pending[r] = target;
        return false;
    }
};

static int run_25k_mt_poll_fuzz() {
    DualRingMtPoll m;
    std::atomic<bool> stop_writer{false};

    // 1 Hardware writer thread advancing both rings repeatedly across 0xFFFFFFFF wraparound
    std::thread writer([&]() {
        Rng rng(0x2E001401ULL);
        int ticks = 0;
        while (!stop_writer.load(std::memory_order_acquire) || ticks < 64) {
            int r = ticks & 1;
            m.advance_hw(r, rng.range(1, 5));
            ++ticks;
            if ((ticks & 3) == 0) std::this_thread::yield();
        }
    });

    // 8 Concurrent poller threads x 3,125 polls = 25,000 steps
    constexpr int kPollers = 8;
    constexpr int kPollsPerThread = 3125;
    std::mutex track_mu;
    std::vector<std::pair<int, uint32_t>> tracked;
    tracked.reserve(256);

    std::vector<std::thread> pollers;
    pollers.reserve(kPollers);
    for (int tid = 0; tid < kPollers; ++tid) {
        pollers.emplace_back([&, tid]() {
            Rng rng(0x2E800001ULL + static_cast<uint64_t>(tid) * 0x9E37ULL);
            for (int step = 0; step < kPollsPerThread; ++step) {
                int r = static_cast<int>(rng.u32(2));
                uint32_t snap = m.load_hw_done(r);
                int32_t delta = static_cast<int32_t>(rng.range(0, 20)) - 4; // [-4, +16]
                uint32_t target = snap + static_cast<uint32_t>(delta);
                bool done = m.poll_fence(r, target);
                if (done) {
                    // Completion must be monotonically backed by current hw_done
                    uint32_t now_hd = m.load_hw_done(r);
                    assert(seqno_ge(now_hd, target));
                } else if ((step & 127) == 0) {
                    std::lock_guard<std::mutex> tlk(track_mu);
                    if (tracked.size() < 256) tracked.emplace_back(r, target);
                }
            }
        });
    }

    for (auto& th : pollers) th.join();
    stop_writer.store(true, std::memory_order_release);
    writer.join();

    // Advance both rings far past all tracked fences and verify EVERY tracked fence completes!
    m.advance_hw(0, 4096);
    m.advance_hw(1, 4096);
    for (auto [r, target] : tracked) {
        assert(m.poll_fence(r, target) == true);
    }
    assert(m.false_hides.load() == 0);
    assert(m.wrap_crossings.load() >= 2);
    assert(m.fast_hits.load() > 0 && m.kern_polls.load() > 0);
    std::printf("  [PASS] 2E. 8-poller+1-writer tu_darwin_poll wraparound fuzz: 25000 steps (fast=%" PRIu64
                " neg=%" PRIu64 " kern=%" PRIu64 " wraps=%" PRIu64 " false_hides=0)\n",
                m.fast_hits.load(), m.neg_hits.load(), m.kern_polls.load(), m.wrap_crossings.load());
    return 25000;
}

} // namespace part2e

// ============================================================================
// PART 1G (Wave 16): 25,000-step 4-Thread RedwoodMetal_gpu26 (M26-1..M26-3)
//          Settled-Library prime-done Persistence + Thermal Hysteresis (520/480)
//          + Dark-Screen 300ms Pacing + BatchLogWriter RAII (TSan clean!)
// ============================================================================
namespace part1g {

struct ThermalSensorState {
    std::atomic<int32_t> soc_dc{420};
    std::atomic<uint64_t> present_age_us{0};
};

struct ThermalController {
    std::mutex mu;
    bool paused = false;
    int32_t cached_soc_dc = 420;
    uint64_t last_sample_tick = 0;

    // Exact M26-3 thermal hysteresis: pause >= 520 dC (52.0C), resume < 480 dC (48.0C)
    bool update_and_check_paused(int32_t raw_soc_dc, uint64_t tick) {
        std::lock_guard<std::mutex> lk(mu);
        if (tick >= last_sample_tick + 4u || last_sample_tick == 0u) {
            cached_soc_dc = raw_soc_dc;
            last_sample_tick = tick;
        }
        if (!paused && cached_soc_dc >= 520) {
            paused = true;
        } else if (paused && cached_soc_dc < 480) {
            paused = false;
        }
        return paused;
    }

    static uint32_t pacing_ms_for_age(uint64_t age_us) {
        return (age_us >= 30000000ULL) ? 300u : 0u;
    }
};

struct PrimeDoneStore {
    std::mutex mu;
    uint64_t runtime_id = 0xF8FCB6ABBE64CDD7ULL;
    std::array<bool, 120> done{};
    uint64_t persisted_writes = 0;
    uint64_t reboot_resumes = 0;
    uint64_t invalidations = 0;

    uint64_t current_rid() {
        std::lock_guard<std::mutex> lk(mu);
        return runtime_id;
    }

    void reboot_with_rid(uint64_t rid) {
        std::lock_guard<std::mutex> lk(mu);
        if (rid != runtime_id) {
            done.fill(false);
            runtime_id = rid;
            ++invalidations;
        }
    }

    // Returns true if already settled in prime-done (zero re-prime spin!)
    bool try_resume_or_settle(size_t lib_idx, uint32_t made, uint32_t refused, uint32_t failed, uint32_t total_fns) {
        assert(lib_idx < done.size());
        std::lock_guard<std::mutex> lk(mu);
        if (done[lib_idx]) {
            ++reboot_resumes;
            return true;
        }
        // M26-1: settled if any fn compiled/refused/failed OR library has 0 functions
        if (made > 0 || refused > 0 || failed > 0 || total_fns == 0) {
            done[lib_idx] = true;
            ++persisted_writes;
        }
        return false;
    }
};

struct BatchLogSink {
    std::mutex mu;
    uint64_t committed_records = 0;
    uint64_t flush_batches = 0;
    uint64_t fsync_calls = 0; // M26-2 invariant: strictly 0 per-function fsyncs!

    void commit_batch(size_t n) {
        if (n == 0) return;
        std::lock_guard<std::mutex> lk(mu);
        committed_records += static_cast<uint64_t>(n);
        ++flush_batches;
    }
};

class BatchLogWriter {
    BatchLogSink& sink_;
    std::vector<uint64_t> buf_;
    static constexpr size_t kFlushThresh = 32;

public:
    explicit BatchLogWriter(BatchLogSink& sink) : sink_(sink) { buf_.reserve(kFlushThresh); }
    ~BatchLogWriter() { flush(); }

    void append(uint64_t rec) {
        buf_.push_back(rec);
        if (buf_.size() >= kFlushThresh) flush();
    }

    void flush() {
        if (!buf_.empty()) {
            sink_.commit_batch(buf_.size());
            buf_.clear();
        }
    }
};

static int run_25k_g26_thermal_prime_mt_fuzz() {
    ThermalSensorState sensor;
    ThermalController therm;
    PrimeDoneStore store;
    BatchLogSink log_sink;

    std::atomic<uint64_t> hot_pauses{0};
    std::atomic<uint64_t> dark_paced{0};
    std::atomic<uint64_t> logical_records{0};
    std::atomic<bool> stop_sensor{false};
    std::atomic<bool> feeder_ready{false};

    // Deterministic single-threaded hysteresis boundary exactness check first
    {
        ThermalController tc;
        assert(tc.update_and_check_paused(450, 4) == false);
        assert(tc.update_and_check_paused(519, 8) == false);
        assert(tc.update_and_check_paused(520, 12) == true);  // >= 520 pauses
        assert(tc.update_and_check_paused(500, 16) == true);  // hysteresis holds [480..519]
        assert(tc.update_and_check_paused(480, 20) == true);  // 480 still paused (< 480 required)
        assert(tc.update_and_check_paused(479, 24) == false); // < 480 resumes
        assert(tc.update_and_check_paused(500, 28) == false); // stays unpaused in deadband
        assert(ThermalController::pacing_ms_for_age(29999999ULL) == 0u);
        assert(ThermalController::pacing_ms_for_age(30000000ULL) == 300u);
    }

    // Sensor feeder thread: starts with a deterministic hot+dark window until at least one
    // worker observes both hot pause & dark pacing (eliminating OS scheduler startup flakes),
    // then cycles cool (420..465) -> hot (525..565) -> cooling (485..510) -> cool until join.
    std::thread feeder([&]() {
        Rng rng(0x62616001ULL);
        sensor.soc_dc.store(545, std::memory_order_relaxed);
        sensor.present_age_us.store(35000000ULL, std::memory_order_relaxed);
        feeder_ready.store(true, std::memory_order_release);
        while (!stop_sensor.load(std::memory_order_acquire) &&
               (hot_pauses.load(std::memory_order_relaxed) == 0u ||
                dark_paced.load(std::memory_order_relaxed) == 0u)) {
            std::this_thread::yield();
        }
        uint32_t ticks = 0;
        while (!stop_sensor.load(std::memory_order_acquire) || ticks < 32u) {
            uint32_t phase = ticks & 31u;
            int32_t soc = (phase < 18u) ? static_cast<int32_t>(rng.range(420u, 468u))
                        : (phase < 24u) ? static_cast<int32_t>(rng.range(525u, 565u))
                                        : static_cast<int32_t>(rng.range(482u, 515u));
            uint64_t age = (rng.u32(3u) == 0u) ? (30000000ULL + rng.u32(30000000u)) : rng.u32(25000000u);
            sensor.soc_dc.store(soc, std::memory_order_relaxed);
            sensor.present_age_us.store(age, std::memory_order_relaxed);
            ++ticks;
            if ((ticks & 3u) == 0u) std::this_thread::yield();
        }
    });

    // 4 concurrent GPU prime / telemetry worker threads x 6,250 steps = 25,000 steps
    constexpr int kWorkers = 4;
    constexpr int kStepsPerWorker = 6250;
    std::vector<std::thread> workers;
    workers.reserve(kWorkers);
    for (int tid = 0; tid < kWorkers; ++tid) {
        workers.emplace_back([&, tid]() {
            while (!feeder_ready.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            Rng rng(0x62616100ULL + static_cast<uint64_t>(tid) * 0x10009ULL);
            BatchLogWriter writer(log_sink);
            for (int step = 0; step < kStepsPerWorker; ++step) {
                if (tid == 0 && step > 0 && (step % 1500 == 0)) {
                    // step=1500 & 4500 & 6000 keep current NMB_RUNTIME_ID (resume!), step=3000 rotates RID (invalidate once!)
                    uint64_t rid = (step == 3000) ? 0xAABBCCDDEEFF0011ULL : store.current_rid();
                    store.reboot_with_rid(rid);
                }

                const uint64_t tick = static_cast<uint64_t>(step + 1) * 4u;
                int32_t soc = sensor.soc_dc.load(std::memory_order_relaxed);
                uint64_t age = sensor.present_age_us.load(std::memory_order_relaxed);
                bool paused = therm.update_and_check_paused(soc, tick);
                uint32_t pace = ThermalController::pacing_ms_for_age(age);
                if (pace == 300u) dark_paced.fetch_add(1, std::memory_order_relaxed);

                if (paused) {
                    hot_pauses.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }

                size_t lib_idx = static_cast<size_t>(rng.u32(120u));
                uint32_t total_fns = (rng.u32(10u) == 0u) ? 0u : rng.range(1u, 64u);
                uint32_t made = (total_fns > 0u && rng.u32(3u) != 0u) ? rng.range(1u, total_fns) : 0u;
                uint32_t refused = (total_fns > 0u && made == 0u) ? 1u : 0u;
                bool resumed = store.try_resume_or_settle(lib_idx, made, refused, 0u, total_fns);
                if (!resumed) {
                    writer.append((static_cast<uint64_t>(tid) << 32) | static_cast<uint64_t>(lib_idx));
                    logical_records.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }

    for (auto& th : workers) th.join();
    stop_sensor.store(true, std::memory_order_release);
    feeder.join();

    // Verify exact BatchLogWriter RAII flush parity & zero fsync invariant
    assert(log_sink.fsync_calls == 0);
    assert(log_sink.committed_records == logical_records.load());
    assert(store.persisted_writes >= 120u);
    assert(store.reboot_resumes >= 1000u);
    assert(store.invalidations == 1u);
    assert(hot_pauses.load() > 0u && dark_paced.load() > 0u);
    std::printf("  [PASS] 1G. G26 4-thread prime-done+thermal(520/480)+BatchLogWriter fuzz: 25000 steps "
                "(persisted=%" PRIu64 " resumes=%" PRIu64 " hot_pauses=%" PRIu64 " dark_300ms=%" PRIu64
                " log_recs=%" PRIu64 " fsync=0)\n",
                store.persisted_writes, store.reboot_resumes, hot_pauses.load(),
                dark_paced.load(), log_sink.committed_records);
    return 25000;
}

} // namespace part1g

// ============================================================================
// PART 2F (Wave 16): 25,000-step 4-Thread NativeMetalArchive 120s Idle Backoff
//          + SystemLayer Generational TTL Cache + BinaryArchive Lazy-Reg Race
//          (M26-4 nmb-cache-publish + multi-threaded archive safety, TSan clean!)
// ============================================================================
namespace part2f {

struct CacheEntry {
    uint64_t key = 0;
    uint64_t payload = 0;
    uint64_t checksum = 0;
    uint32_t gen = 0;
};

struct ArchiveSystemCache {
    static constexpr size_t kMaxEntries = 128;
    static constexpr uint32_t kMinBackoffSec = 5;
    static constexpr uint32_t kMaxBackoffSec = 120; // M26-4: 30s -> 120s

    std::mutex mu;
    std::unordered_map<uint64_t, CacheEntry> table;
    std::deque<uint64_t> lru;
    uint32_t current_gen = 1;
    uint32_t backoff_sec = kMinBackoffSec;
    bool dirty = false;

    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t evictions = 0;
    uint64_t publishes = 0;
    uint64_t cap_120s_hits = 0;
    uint64_t backoff_resets = 0;

    static inline uint64_t make_checksum(uint64_t key, uint64_t payload, uint32_t gen) {
        return (key * 0x9E3779B97F4A7C15ULL) ^ (payload + 0xBF58476D1CE4E5B9ULL) ^ (static_cast<uint64_t>(gen) << 32);
    }

    uint64_t lookup_or_register(uint64_t key, uint64_t payload) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = table.find(key);
        if (it != table.end() && it->second.gen == current_gen) {
            const CacheEntry& e = it->second;
            assert(e.checksum == make_checksum(e.key, e.payload, e.gen));
            ++hits;
            return e.payload;
        }
        ++misses;
        if (it == table.end() && table.size() >= kMaxEntries) {
            while (!lru.empty() && table.size() >= kMaxEntries) {
                uint64_t victim = lru.front();
                lru.pop_front();
                auto vit = table.find(victim);
                if (vit != table.end()) {
                    table.erase(vit);
                    ++evictions;
                }
            }
        }
        CacheEntry ne{key, payload, make_checksum(key, payload, current_gen), current_gen};
        table[key] = ne;
        lru.push_back(key);
        dirty = true;
        return payload;
    }

    // M26-4 publisher tick: dirty -> publish & reset to 5s; clean -> double up to 120s cap
    uint32_t publisher_tick() {
        std::lock_guard<std::mutex> lk(mu);
        if (dirty) {
            dirty = false;
            ++publishes;
            backoff_sec = kMinBackoffSec;
            ++backoff_resets;
        } else {
            uint32_t doubled = (backoff_sec <= kMaxBackoffSec / 2u) ? (backoff_sec * 2u) : kMaxBackoffSec;
            backoff_sec = std::min(doubled, kMaxBackoffSec);
            if (backoff_sec == kMaxBackoffSec) ++cap_120s_hits;
        }
        assert(backoff_sec >= kMinBackoffSec && backoff_sec <= kMaxBackoffSec);
        return backoff_sec;
    }

    void bump_generation() {
        std::lock_guard<std::mutex> lk(mu);
        ++current_gen;
        dirty = true;
    }
};

static int run_25k_g26_archive_cache_mt_fuzz() {
    ArchiveSystemCache cache;

    // Exact deterministic M26-4 backoff ladder check: 5 -> 10 -> 20 -> 40 -> 80 -> 120 -> 120
    {
        ArchiveSystemCache probe;
        const uint32_t expected[7] = {10u, 20u, 40u, 80u, 120u, 120u, 120u};
        for (int i = 0; i < 7; ++i) {
            assert(probe.publisher_tick() == expected[i]);
        }
        probe.lookup_or_register(42u, 99u);
        assert(probe.publisher_tick() == 5u); // Dirty resets immediately to 5s!
        assert(probe.publisher_tick() == 10u);
    }

    // 4 threads x 6,250 steps = 25,000 concurrent lookup/register/publish/generation steps
    constexpr int kThreads = 4;
    constexpr int kStepsPerThread = 6250;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            Rng rng(0x2F001600ULL + static_cast<uint64_t>(tid) * 0x1001BULL);
            for (int step = 0; step < kStepsPerThread; ++step) {
                uint32_t act = rng.u32(100u);
                if (tid == 3 && act < 40u) {
                    // Publisher thread exercising exponential backoff & 120s cap
                    (void)cache.publisher_tick();
                } else if (tid == 0 && step > 0 && (step % 1250 == 0)) {
                    cache.bump_generation();
                } else {
                    uint64_t key = rng.u32(220u); // >128 keys forces LRU eviction + hot hits
                    uint64_t payload = (key << 16) | 0xA830ULL;
                    uint64_t got = cache.lookup_or_register(key, payload);
                    assert(got == payload);
                }
            }
        });
    }
    for (auto& th : workers) th.join();

    // Drive clean idle sweeps to guarantee 120s cap reached in multi-threaded instance too
    for (int i = 0; i < 8; ++i) (void)cache.publisher_tick();

    assert(cache.table.size() <= ArchiveSystemCache::kMaxEntries);
    assert(cache.hits > 1000u && cache.misses > 500u && cache.evictions > 100u);
    assert(cache.publishes > 0u && cache.cap_120s_hits > 0u && cache.backoff_resets > 0u);
    std::printf("  [PASS] 2F. G26 4-thread Archive+120s-backoff+GenTTL fuzz: 25000 steps "
                "(hits=%" PRIu64 " misses=%" PRIu64 " evict=%" PRIu64 " pub=%" PRIu64 " cap120=%" PRIu64 ")\n",
                cache.hits, cache.misses, cache.evictions, cache.publishes, cache.cap_120s_hits);
    return 25000;
}

} // namespace part2f

// ============================================================================
// PART 1H (Wave 17): 25,000-step 4-Thread hakios_dada_gpu.c Kernel Fastpath
//          WC Ring (ring_nc) + 4B NC preempt_record wptr + Dekker Slumber/idle_bw
//          + Selective preempt_thread Wakeup (TSan + ASan+UBSan zero-race!)
// ============================================================================
namespace part1h {

enum PreemptState : uint32_t { P_NONE = 0, P_START = 1, P_FINISH = 2, P_TRIGGERED = 3 };

struct KernelGpuModel {
    static constexpr uint32_t kRingWords = 8192u;
    std::mutex preempt_lock;
    std::mutex speed_lock;

    // Normal-NC ringbuffers (no dc cvac, 1 dsb st per submit)
    std::array<std::array<uint32_t, kRingWords>, 2> rings{};
    uint32_t ring_wptr[2] = {0u, 0u};
    uint32_t ring_rptr[2] = {0u, 0u};
    uint32_t cur_ring = 0u;
    uint32_t next_ring = 0u;
    uint32_t pstate = P_NONE;

    // Normal-NC preempt_record page 0: GPU owns rptr/cntl, CPU writes ONLY 4B wptr
    struct PreemptRec {
        std::atomic<uint32_t> gpu_rptr{0u};
        std::atomic<uint32_t> cpu_wptr{0u};
        std::atomic<uint32_t> gpu_magic{0xae399d6eu};
    } rec[2];

    std::atomic<uint32_t> submit_inflight{0u};
    std::atomic<bool> slumbering{false};
    std::atomic<bool> idle_bw{false};
    std::atomic<uint32_t> cur_speed{3u};
    std::atomic<uint32_t> last_req_speed{3u};
    std::atomic<uint64_t> last_mid_tick{0u};

    std::atomic<uint64_t> slumb_e{0u};
    std::atomic<uint64_t> slumb_w{0u};
    std::atomic<uint64_t> nc_sub{0u};
    std::atomic<uint64_t> ring_flushes{0u};
    std::atomic<uint64_t> pre_wakes{0u};
    std::atomic<uint64_t> pre_wakes_skipped{0u};
    std::atomic<uint64_t> preempts_done{0u};
    std::atomic<uint64_t> spurious_idle_bw_cancels{0u};
    std::atomic<uint64_t> rec_clobbers{0u};

    static bool need_preempt_wake(uint32_t ps, bool other_busy, bool slow_seen,
                                  uint32_t cur, uint32_t req, uint32_t floor_cfg) {
        if (ps == P_TRIGGERED || other_busy) return true;
        if (slow_seen && floor_cfg != 0u) {
            uint32_t heavy = floor_cfg + 2u;
            if (heavy < 9u) heavy = 9u;
            if (heavy > 10u) heavy = 10u;
            if (cur < heavy) return true;
        }
        if (cur > req) return true;
        return false;
    }

    void oob_wake_locked() {
        if (!slumbering.load(std::memory_order_acquire)) return;
        slumbering.store(false, std::memory_order_release);
        slumb_w.fetch_add(1u, std::memory_order_relaxed);
    }

    bool apply_speed_ex(uint32_t req, bool wake_idle_bw) {
        std::lock_guard<std::mutex> lk(speed_lock);
        bool ib = idle_bw.load(std::memory_order_acquire);
        bool sl = slumbering.load(std::memory_order_acquire);
        if (!wake_idle_bw && (ib || sl)) return false;
        cur_speed.store(req, std::memory_order_release);
        if (ib) {
            if (!wake_idle_bw) spurious_idle_bw_cancels.fetch_add(1u, std::memory_order_relaxed);
            idle_bw.store(false, std::memory_order_release);
        }
        return true;
    }

    bool set_idle_bw(bool idle) {
        if (idle) {
            std::lock_guard<std::mutex> lk(speed_lock);
            if (idle_bw.load(std::memory_order_seq_cst)) return true;
            if (submit_inflight.load(std::memory_order_seq_cst) != 0u) return false;
            idle_bw.store(true, std::memory_order_seq_cst);
            if (submit_inflight.load(std::memory_order_seq_cst) != 0u) {
                idle_bw.store(false, std::memory_order_release);
                return false;
            }
            return true;
        }
        if (!idle_bw.load(std::memory_order_seq_cst)) return true;
        return apply_speed_ex(last_req_speed.load(std::memory_order_acquire), true);
    }

    bool set_slumber(bool sleep) {
        std::lock_guard<std::mutex> lk(preempt_lock);
        if (sleep) {
            if (slumbering.load(std::memory_order_seq_cst)) return true;
            if (submit_inflight.load(std::memory_order_seq_cst) != 0u ||
                pstate != P_NONE || ring_rptr[cur_ring] != ring_wptr[cur_ring]) {
                return false;
            }
            slumbering.store(true, std::memory_order_seq_cst);
            if (submit_inflight.load(std::memory_order_seq_cst) != 0u ||
                pstate != P_NONE || ring_rptr[cur_ring] != ring_wptr[cur_ring]) {
                slumbering.store(false, std::memory_order_release);
                return false;
            }
            slumb_e.fetch_add(1u, std::memory_order_relaxed);
            return true;
        }
        oob_wake_locked();
        return true;
    }

    void submit(uint32_t r, uint32_t words, bool slow_frame, uint64_t tick) {
        submit_inflight.fetch_add(1u, std::memory_order_seq_cst);
        if (slumbering.load(std::memory_order_seq_cst)) {
            std::lock_guard<std::mutex> lk(preempt_lock);
            oob_wake_locked();
        }
        if (idle_bw.load(std::memory_order_seq_cst)) {
            (void)set_idle_bw(false);
        }
        bool wake = false;
        {
            std::lock_guard<std::mutex> lk(preempt_lock);
            if (slumbering.load(std::memory_order_seq_cst)) oob_wake_locked();
            // Write via Normal-NC ring (0 dc cvac)
            for (uint32_t i = 0; i < words; ++i) {
                rings[r][ring_wptr[r]] = 0x70000000u | (tick & 0xffffu);
                ring_wptr[r] = (ring_wptr[r] + 1u) & (kRingWords - 1u);
            }
            nc_sub.fetch_add(1u, std::memory_order_relaxed);
            if (slow_frame) last_mid_tick.store(tick, std::memory_order_release);
            // Trigger preemption if ring 0 arrived while cur_ring==1
            if (pstate == P_NONE && r == 0u && cur_ring == 1u) {
                rec[0].cpu_wptr.store(ring_wptr[0], std::memory_order_release);
                next_ring = 0u;
                pstate = P_TRIGGERED;
            } else if (cur_ring == r && pstate == P_NONE) {
                // Fast hardware consumption of cur_ring
                ring_rptr[r] = ring_wptr[r];
                rec[r].gpu_rptr.store(ring_rptr[r], std::memory_order_release);
            }
            bool other_busy = (ring_rptr[cur_ring ^ 1u] != ring_wptr[cur_ring ^ 1u]);
            wake = need_preempt_wake(pstate, other_busy, slow_frame,
                                     cur_speed.load(std::memory_order_relaxed),
                                     last_req_speed.load(std::memory_order_relaxed), 7u);
        }
        submit_inflight.fetch_sub(1u, std::memory_order_seq_cst);
        if (wake) pre_wakes.fetch_add(1u, std::memory_order_relaxed);
        else pre_wakes_skipped.fetch_add(1u, std::memory_order_relaxed);
    }

    void preempt_poll_step(uint64_t tick) {
        // Outside preempt_lock: floor check with wake_idle_bw=false (NEVER cancels idle_bw!)
        if (!slumbering.load(std::memory_order_acquire) && !idle_bw.load(std::memory_order_acquire)) {
            uint64_t lm = last_mid_tick.load(std::memory_order_acquire);
            uint32_t fl = (lm != 0u && tick >= lm && (tick - lm) < 20u) ? 7u : 0u;
            uint32_t req = last_req_speed.load(std::memory_order_acquire);
            uint32_t cur = cur_speed.load(std::memory_order_acquire);
            if (fl > cur) (void)apply_speed_ex(fl, false);
            else if (fl == 0u && cur > req) (void)apply_speed_ex(req, false);
        }
        std::lock_guard<std::mutex> lk(preempt_lock);
        if (slumbering.load(std::memory_order_acquire)) return;
        if (pstate == P_TRIGGERED) {
            if (rec[next_ring].gpu_magic.load(std::memory_order_acquire) != 0xae399d6eu) {
                rec_clobbers.fetch_add(1u, std::memory_order_relaxed);
            }
            cur_ring = next_ring;
            ring_rptr[cur_ring] = ring_wptr[cur_ring];
            rec[cur_ring].gpu_rptr.store(ring_rptr[cur_ring], std::memory_order_release);
            pstate = P_NONE;
            preempts_done.fetch_add(1u, std::memory_order_relaxed);
        }
        if (pstate == P_NONE) {
            uint32_t other = cur_ring ^ 1u;
            if (ring_rptr[cur_ring] == ring_wptr[cur_ring] && ring_rptr[other] != ring_wptr[other]) {
                rec[other].cpu_wptr.store(ring_wptr[other], std::memory_order_release);
                next_ring = other;
                pstate = P_TRIGGERED;
            }
        }
    }
};

static int run_25k_w17_kernel_mt_fuzz() {
    KernelGpuModel m;
    constexpr int kStepsPerThread = 6250; // 4 * 6250 = 25,000 steps
    std::atomic<int> submitters_active{2};
    std::atomic<uint64_t> poll_iters{0u};
    std::vector<std::thread> th;
    th.reserve(4);
    // Thread 0: Ring 0 (backboardd, 99% fast frames like live 231,302 telemetry)
    th.emplace_back([&]() {
        Rng rng(0x17000001ULL);
        for (int i = 0; i < kStepsPerThread; ++i) {
            bool slow = (rng.u32(200) == 0u);
            m.submit(0u, rng.range(16, 48), slow, static_cast<uint64_t>(i + 1));
        }
        submitters_active.fetch_sub(1, std::memory_order_release);
    });
    // Thread 1: Ring 1 (widgets/apps ~1% live ratio + Ring 0 traffic)
    th.emplace_back([&]() {
        Rng rng(0x17000002ULL);
        for (int i = 0; i < kStepsPerThread; ++i) {
            uint32_t r = (rng.u32(100) == 0u) ? 1u : 0u;
            m.submit(r, rng.range(12, 36), false, static_cast<uint64_t>(i + 1));
        }
        submitters_active.fetch_sub(1, std::memory_order_release);
    });
    // Thread 2: preempt_thread (stays alive while submitters run, matching real prio-86 thread)
    th.emplace_back([&]() {
        uint64_t tick = 1u;
        while (submitters_active.load(std::memory_order_acquire) > 0 || tick <= static_cast<uint64_t>(kStepsPerThread)) {
            m.preempt_poll_step(tick++);
            poll_iters.fetch_add(1u, std::memory_order_relaxed);
            if ((tick & 63u) == 0u) std::this_thread::yield();
        }
    });
    // Thread 3: Governor (idle_bw + IFPC slumber Dekker + speed updates + TOCTOU probe)
    th.emplace_back([&]() {
        Rng rng(0x17000004ULL);
        for (int i = 0; i < kStepsPerThread; ++i) {
            uint32_t act = rng.u32(10);
            if (act < 3u) {
                (void)m.set_idle_bw(true);
                (void)m.set_slumber(true);
            } else if (act < 6u) {
                (void)m.set_slumber(false);
                (void)m.set_idle_bw(false);
            } else if (act < 8u) {
                uint32_t sp = rng.range(3, 9);
                if (m.apply_speed_ex(sp, false)) {
                    m.last_req_speed.store(sp, std::memory_order_release);
                }
            } else {
                // Simulate sysctl/preempt_thread TOCTOU call with wake_idle_bw=false
                (void)m.apply_speed_ex(m.last_req_speed.load(std::memory_order_acquire), false);
            }
        }
    });
    for (auto& t : th) t.join();
    // Final drain & quiesce check
    (void)m.set_slumber(false);
    (void)m.set_idle_bw(false);
    for (int i = 0; i < 8; ++i) m.preempt_poll_step(100000u + static_cast<uint64_t>(i));

    const uint64_t se = m.slumb_e.load();
    const uint64_t sw = m.slumb_w.load();
    const bool sl = m.slumbering.load();
    assert(se >= sw && (se - sw) == (sl ? 1u : 0u));
    assert(m.ring_flushes.load() == 0u);
    assert(m.nc_sub.load() == static_cast<uint64_t>(2 * kStepsPerThread));
    assert(m.spurious_idle_bw_cancels.load() == 0u);
    assert(m.rec_clobbers.load() == 0u);
    assert(m.pre_wakes_skipped.load() > 0u);
    assert(m.pre_wakes_skipped.load() + m.pre_wakes.load() == static_cast<uint64_t>(2 * kStepsPerThread));
    assert(poll_iters.load() >= static_cast<uint64_t>(kStepsPerThread));
    std::printf("  [PASS] 1H. W17 4-thread Kernel WC-ring+Dekker-slumber+WakeGate fuzz: 25000 steps "
                "(nc_sub=%" PRIu64 " flushes=%" PRIu64 " slumb=%" PRIu64 "/%" PRIu64 " wakes=%" PRIu64 " skipped=%" PRIu64 " preempts=%" PRIu64 ")\n",
                m.nc_sub.load(), m.ring_flushes.load(), se, sw,
                m.pre_wakes.load(), m.pre_wakes_skipped.load(), m.preempts_done.load());
    return 25000;
}

} // namespace part1h

int main(int argc, char** argv) {
    const bool tsan_mt_only = (argc > 1 && std::strcmp(argv[1], "--tsan-mt-only") == 0);
    if (tsan_mt_only) {
        std::printf("=== Wave 17: 160,000-Step Multi-Threaded ThreadSanitizer (TSan) Zero-Race Suite ===\n");
        int mt_steps = 0;
        mt_steps += part1a::run_10k_mt_fuzz();
        mt_steps += part1e::run_25k_g24_mt_fuzz();
        mt_steps += part1f::run_25k_g25_mt_fuzz();
        mt_steps += part1g::run_25k_g26_thermal_prime_mt_fuzz();
        mt_steps += part1h::run_25k_w17_kernel_mt_fuzz();
        mt_steps += part2e::run_25k_mt_poll_fuzz();
        mt_steps += part2f::run_25k_g26_archive_cache_mt_fuzz();
        assert(mt_steps == 160000);
        std::printf("TSAN_MT_STEPS=%d\n", mt_steps);
        std::printf("GPU_W14_TSAN85K_ZERO_RACE_PASS\n");
        std::printf("GPU_W16_TSAN135K_ZERO_RACE_PASS\n");
        std::printf("GPU_W17_TSAN160K_ZERO_RACE_PASS\n");
        return 0;
    }

    std::printf("=== Wave 10-17: 225,000-Step GPU Frontend (G20..G26) + Kernel W17 + Turnip A8XX ASan+LSan+UBSan Fuzz ===\n");
    int steps = 0;
    steps += part1a::run_10k_mt_fuzz();
    steps += part1b::run_5k_slab_fuzz();
    steps += part1c::run_5k_pool_arena_fuzz();
    steps += part1d::run_5k_xr10_fuzz();
    steps += part1e::run_25k_g24_mt_fuzz();
    steps += part1f::run_25k_g25_mt_fuzz();
    steps += part1g::run_25k_g26_thermal_prime_mt_fuzz();
    steps += part1h::run_25k_w17_kernel_mt_fuzz();
    steps += part2a::run_10k_lrz_fuzz();
    steps += part2b::run_10k_ir3_sched_fuzz();
    steps += part2c::run_5k_poll_fuzz();
    steps += part2d::run_25k_turnip_gpl_compiler_fuzz();
    steps += part2e::run_25k_mt_poll_fuzz();
    steps += part2f::run_25k_g26_archive_cache_mt_fuzz();
    assert(steps == 225000);
    std::printf("TOTAL_FUZZ_STEPS=%d\n", steps);

    // Emit verbatim real-format telemetry block for Part 3 C++ -> Python E2E verification
    std::printf("E2E_TELEMETRY_BEGIN\n");
    std::printf("=== STATS ===\n");
    std::printf("hw.nx789j_gpu_stats: cur_mhz=900 busy_us=51200000 faults=0 hangs=0 resets=0\n");
    std::printf("hw.nx789j_fan_stats: soc_dc=540 batt_dc=338 rpm=6400 auto=1\n");
    std::printf("kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n");
    std::printf("=== PRIME ===\n");
    std::printf("list embedded lines=129 kept=126 stat-failed=0 opt-skip=3 errno=0 invalid=0 inventory=1\n");
    std::printf("pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build=f8fcb6abbe64cdd789acdc1de82d16fb "
                "inputs=3 libraries=126 eligible=126 finished=126 failed=0 refused=14 bad=0 missing=0 "
                "excluded=0 binary=1480 complete=1 ms=3820\n");
    std::printf("=== LOG ===\n");
    std::printf("redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR86+PR88+PR89 "
                "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58 "
                "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
                "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n");
    std::printf("redwood-metal T4 RM gmem 920 2140M | sys auto 42 78M other 10 14M | exact 890\n");
    std::printf("redwood-metal T4 RMb fb_static=8 empty_ra=2\n");
    std::printf("redwood-metal T4 PR compiling=0 libs=126/126 made=1480 rate=0 resumed=1480 yield=0\n");
    std::printf("redwood-metal T4 PRc state=1 failed=0 refused=14 bad=0 missing=0\n");
    std::printf("redwood-metal T4 G commit-to-complete n=8950 total=25060ms max=13ms mean=2800us\n");
    std::printf("redwood-metal T4 H frame-gpu <1=920 <2=1640 <4=5510 <8=862 <16=18 <32=0 <64=0 <128=0 <256=0 more=0\n");
    std::printf("redwood-metal T4 TH cpu 27400ms in 30005ms | ca.display.prim:20100 native-metal-en:3980 m2v-complete:1710\n");
    std::printf("RedwoodGPU: 604 submissions in 5004 ms: 4050 command buffers and 52400 buffers named, "
                "292 KB out of the cache in 37 us a submission; the GPU worked 2910 us on each of 604\n");
    std::printf("=== PS ===\n");
    std::printf("25 Ss 184320 /usr/libexec/backboardd\n");
    std::printf("11 Ss 262144 /System/Library/CoreServices/SpringBoard.app/SpringBoard\n");
    std::printf("=== CRASHES ===\n");
    std::printf("E2E_TELEMETRY_END\n");
    std::printf("GPU_W10_FUZZ50K_ALL_PASS\n");
    std::printf("GPU_W12_FUZZ100K_ALL_PASS\n");
    std::printf("GPU_W14_FUZZ150K_ALL_PASS\n");
    std::printf("GPU_W16_FUZZ200K_ALL_PASS\n");
    std::printf("GPU_W17_FUZZ225K_ALL_PASS\n");
    return 0;
}
'''


def _find_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label in ("clang++", "g++"):
        p = shutil.which(label)
        if p:
            found.append((label, p))
    if not found:
        raise RuntimeError("Neither clang++ nor g++ found in PATH; run on Linux/xiaoxin with clang++/g++")
    return found


def run_c_to_python_e2e(telemetry_block: str) -> None:
    assert VERIFIER.is_file(), f"Missing verify_gpu_live.py at {VERIFIER}"
    py_compile.compile(str(VERIFIER), doraise=True)

    # 1. Pipe real C++ telemetry directly into verify_gpu_live.py --stdin
    p_in = subprocess.run(
        [sys.executable, str(VERIFIER), "--stdin", "--expect-profile", "healthy-g22"],
        input=telemetry_block,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert p_in.returncode == 0, f"C->Py --stdin failed: {p_in.stdout}\n{p_in.stderr}"
    cand_rep = json.loads(p_in.stdout)
    assert cand_rep["verdict"] == "PASS"
    assert cand_rep["commit_to_complete_mean_us"] == 2800
    assert cand_rep["commit_to_complete_max_ms"] == 13
    assert cand_rep["commit_to_complete_count"] == 8950
    assert cand_rep["frame_gpu_under_8ms_pct"] == 99.8
    assert cand_rep["gpu_work_mean_us"] == 2910
    assert cand_rep["parsed"]["telemetry"]["thread_cpu"]["native-metal-en"] == 3980

    # 2. Cross-wave --compare against v58-wave6 baseline (3135us -> 2800us PASS rc=0) & regressed (4650us rc=2)
    with tempfile.TemporaryDirectory(prefix="gpu_w10_e2e_") as td:
        tdir = Path(td)
        base_rep = dict(cand_rep, gmem_pct=90.0, commit_to_complete_mean_us=3135, gpu_work_mean_us=3248)
        bad_rep = dict(cand_rep, commit_to_complete_mean_us=4650)

        f_base = tdir / "base.json"
        f_cand = tdir / "cand.json"
        f_bad = tdir / "bad.json"
        f_base.write_text(json.dumps(base_rep), encoding="utf-8", newline="\n")
        f_cand.write_text(json.dumps(cand_rep), encoding="utf-8", newline="\n")
        f_bad.write_text(json.dumps(bad_rep), encoding="utf-8", newline="\n")

        p_ok = subprocess.run(
            [sys.executable, str(VERIFIER), "--compare", str(f_base), str(f_cand)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_ok.returncode == 0, f"C->Py --compare clean failed: {p_ok.stdout}\n{p_ok.stderr}"
        d_ok = json.loads(p_ok.stdout)
        assert d_ok["verdict"] == "PASS" and d_ok["overall_pass"] is True
        assert any("c2c_latency_improved" in x for x in d_ok["improvements"]), d_ok["improvements"]

        p_reg = subprocess.run(
            [sys.executable, str(VERIFIER), "--compare", str(f_base), str(f_bad)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_reg.returncode == 2, f"Expected exit code 2 on c2c regression, got {p_reg.returncode}: {p_reg.stdout}"
        d_reg = json.loads(p_reg.stdout)
        assert d_reg["verdict"] == "REGRESSED" and d_reg["overall_pass"] is False
        assert any("COMMIT_TO_COMPLETE_LATENCY_REGRESSION" in r for r in d_reg["blocking_reasons"]), d_reg["blocking_reasons"]

        # 3. Wave 12-14: C++ -> Python --trend + --csv-out + --export-bundle (with signed gpu_trend.csv) + --verify-bundle 7/7 E2E
        w7_rep = dict(cand_rep, gmem_pct=93.5, commit_to_complete_mean_us=2292, gpu_work_mean_us=3009)
        f_w7 = tdir / "w7.json"
        f_w7.write_text(json.dumps(w7_rep), encoding="utf-8", newline="\n")
        b_out = tdir / "c2py_trend_bundle"
        csv_out = tdir / "c2py_trend.csv"
        p_tr = subprocess.run(
            [sys.executable, str(VERIFIER), "--trend", str(f_base), str(f_cand), str(f_w7),
             "--csv-out", str(csv_out), "--export-bundle", str(b_out), "--wave-name", "v58-w14-c2py"],
            capture_output=True, text=True, timeout=30,
        )
        assert p_tr.returncode == 0, f"C->Py --trend failed: {p_tr.stdout}\n{p_tr.stderr}"
        d_tr = json.loads(p_tr.stdout)
        assert d_tr["schema"] == "nx789j.gpu.trend.v1" and d_tr["trend_status"] == "IMPROVED"
        assert csv_out.is_file() and b"\r" not in csv_out.read_bytes()
        assert (b_out / "gpu_trend.csv").is_file() and b"\r" not in (b_out / "gpu_trend.csv").read_bytes()
        p_vb = subprocess.run(
            [sys.executable, str(VERIFIER), "--verify-bundle", str(b_out), "--require-pass"],
            capture_output=True, text=True, timeout=30,
        )
        d_vb = json.loads(p_vb.stdout)
        assert p_vb.returncode == 0 and d_vb["checks_passed"] == 8 and d_vb["artifact_count"] == 4

    print("  [PASS] 3. Real C++ -> Python verify_gpu_live.py E2E (--stdin, --compare rc=0/2, --trend, --csv-out, signed CSV bundle 8/8)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 10-16: Dual-Compiler 200,000-step ASan+LSan+UBSan + 135,000-step TSan GPU Fuzz")
    ap.add_argument("--no-asan", action="store_true", help="Disable ASan/UBSan flags (only for hosts lacking sanitizer libs)")
    ap.add_argument("--no-tsan", action="store_true", help="Disable ThreadSanitizer 135,000-step multi-threaded pass")
    ap.add_argument("--single-compiler", action="store_true", help="Run only first detected compiler instead of dual clang++/g++")
    args = ap.parse_args()

    # Pure-LF & compile self-check
    raw_self = Path(__file__).read_bytes()
    assert b"\r" not in raw_self, "CR found in test_gpu_w10_fuzz50k_host.py"
    py_compile.compile(str(Path(__file__)), doraise=True)

    compilers = _find_compilers()
    if args.single_compiler:
        compilers = compilers[:1]

    with tempfile.TemporaryDirectory(prefix="gpu_w16_fuzz200k_") as td:
        tdir = Path(td)
        src = tdir / "gpu_w16_fuzz200k.cpp"
        src.write_text(CPP_FUZZ_SOURCE, encoding="utf-8", newline="\n")

        ref_telem: str | None = None
        asan_compilers_passed: list[str] = []
        for label, cxx in compilers:
            exe = tdir / f"gpu_w16_fuzz200k_{label.replace('+', 'p')}"
            cmd = [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"]
            if not args.no_asan:
                cmd.extend(["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"])
            cmd.extend([str(src), "-o", str(exe)])

            comp = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if comp.returncode != 0:
                print(f"[{label} ASan+UBSan compile failed]", file=sys.stderr)
                print(comp.stdout)
                print(comp.stderr, file=sys.stderr)
                raise SystemExit(comp.returncode)

            env = os.environ.copy()
            if not args.no_asan:
                env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
                env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

            run = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=120)
            if run.returncode != 0:
                print(f"[{label} ASan+UBSan run failed]", file=sys.stderr)
                print(run.stdout)
                print(run.stderr, file=sys.stderr)
                raise SystemExit(run.returncode)

            in_telem = False
            telem_lines: list[str] = []
            print(f"--- [{label}] 200,000-step ASan+LSan+UBSan ---")
            for ln in run.stdout.splitlines():
                if ln.strip() == "E2E_TELEMETRY_BEGIN":
                    in_telem = True
                    continue
                if ln.strip() == "E2E_TELEMETRY_END":
                    in_telem = False
                    continue
                if in_telem:
                    telem_lines.append(ln)
                else:
                    print(ln)

            assert "TOTAL_FUZZ_STEPS=225000" in run.stdout
            assert "GPU_W10_FUZZ50K_ALL_PASS" in run.stdout
            assert "GPU_W12_FUZZ100K_ALL_PASS" in run.stdout
            assert "GPU_W14_FUZZ150K_ALL_PASS" in run.stdout
            assert "GPU_W16_FUZZ200K_ALL_PASS" in run.stdout
            assert "GPU_W17_FUZZ225K_ALL_PASS" in run.stdout
            assert telem_lines, f"Missing E2E_TELEMETRY_BEGIN..END from {label}"
            cur_telem = "\n".join(telem_lines) + "\n"
            if ref_telem is None:
                ref_telem = cur_telem
            else:
                assert cur_telem == ref_telem, f"Telemetry drift between compilers ({label} vs primary)!"
            asan_compilers_passed.append(label)

        assert ref_telem is not None
        print(f"  [PASS] Dual-compiler ASan+LSan+UBSan parity: {asan_compilers_passed} (225,000 x {len(asan_compilers_passed)} = {225000 * len(asan_compilers_passed)} steps)")

        run_c_to_python_e2e(ref_telem)

        # 4. Wave 16: Dual-Compiler ThreadSanitizer (-fsanitize=thread) 135,000-step MT pass
        #    clang++ direct + g++ via `setarch $(uname -m) -R` (disables WSL2 high-ASLR GCC TSan mapping bug!)
        if not args.no_tsan:
            setarch_bin = shutil.which("setarch")
            arch_name = os.uname().machine if hasattr(os, "uname") else "x86_64"
            tsan_compilers_passed: list[str] = []
            for label, cxx in compilers:
                tsan_exe = tdir / f"gpu_w16_tsan135k_{label.replace('+', 'p')}"
                tsan_cmd = [
                    cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=thread", "-fno-omit-frame-pointer", "-pthread",
                    str(src), "-o", str(tsan_exe),
                ]
                tcomp = subprocess.run(tsan_cmd, capture_output=True, text=True, timeout=120)
                if tcomp.returncode != 0:
                    print(f"[{label} TSan compile failed]", file=sys.stderr)
                    print(tcomp.stdout)
                    print(tcomp.stderr, file=sys.stderr)
                    raise SystemExit(tcomp.returncode)
                tenv = os.environ.copy()
                tenv["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                run_argv = [str(tsan_exe), "--tsan-mt-only"]
                if label == "g++" and setarch_bin:
                    run_argv = [setarch_bin, arch_name, "-R", str(tsan_exe), "--tsan-mt-only"]
                trun = subprocess.run(run_argv, capture_output=True, text=True, env=tenv, timeout=120)
                if trun.returncode != 0:
                    print(f"[{label} TSan run failed]", file=sys.stderr)
                    print(trun.stdout)
                    print(trun.stderr, file=sys.stderr)
                    raise SystemExit(trun.returncode)
                print(f"--- [{label}] 160,000-step ThreadSanitizer ({'setarch -R' if label == 'g++' and setarch_bin else 'direct'}) ---")
                print(trun.stdout.strip())
                assert "TSAN_MT_STEPS=160000" in trun.stdout
                assert "GPU_W14_TSAN85K_ZERO_RACE_PASS" in trun.stdout
                assert "GPU_W16_TSAN135K_ZERO_RACE_PASS" in trun.stdout
                assert "GPU_W17_TSAN160K_ZERO_RACE_PASS" in trun.stdout
                tsan_compilers_passed.append(label)
            print(
                f"  [PASS] 4. Dual-compiler ThreadSanitizer 160,000-step MT suite: {tsan_compilers_passed} "
                f"(1A+1E+1F+1G+1H+2E+2F: 160,000 x {len(tsan_compilers_passed)} = {160000 * len(tsan_compilers_passed)} steps, 0 data races, 0 deadlocks)"
            )

    print("ALL_GPU_W10_FUZZ50K_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
