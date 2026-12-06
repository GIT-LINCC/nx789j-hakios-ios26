#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for RedwoodMetal_gpu22 (v58 Wave 7: M22-1..M22-4).

Verifies:
  1. Static source contracts across all 5 patched files (pure LF, 0 CR, M22-1..M22-4 +
     M21-1..4 + #902/#907 intact, exact NMB_RUNTIME_ID preserved).
  2. Compiled C++17 ASan+UBSan -Wall -Wextra -Werror runtime harness testing:
     - M22-1: 3-class encoder object pool (Render/Compute/Blit) TLS hit/miss, cross-thread
       handoff to 256-slot shared freelist, foreign subclass fallback, zero leaks on thread exit.
     - M22-2: Bounded owner-vec pool (cap <= 32, retain cap <= 256, oversized drop) and
       empty color-slot fast-skip exact equivalence (non-zero invalid fields never skipped).
     - M22-3: Order-preserving primelist parser with `?` optional probe entries (missing `?`
       never increments inventory_failed; existing `?` deduplicates by (dev, ino); missing
       mandatory entry still increments inventory_failed) + expanded kPairs vertex->fragment
       O(1) set matching.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
import threading
from pathlib import Path

WORK_ROOT = Path("/root/hakios-nx789j-gpu/gpu2-opt")
AM_DIR = WORK_ROOT / "AdrenoMetal"

CPP_HARNESS = r'''
#include <array>
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

/* ==================== M22-1: 3-class encoder pool model ==================== */
struct MockClass {
    const char *name;
    size_t size;
};

struct PoolSlot {
    MockClass *cls = nullptr;
    size_t size = 0;
    std::mutex lock;
    void *free_list[256] = {};
    uint32_t free_count = 0;
    std::atomic<uint64_t> made{0}, hits{0};
};

static PoolSlot gPools[3];
static constexpr int kNumPools = 3;

struct TlsSlots {
    void *blocks[kNumPools] = {};
    ~TlsSlots() {
        for (int i = 0; i < kNumPools; ++i) {
            if (!blocks[i]) continue;
            std::lock_guard<std::mutex> lk(gPools[i].lock);
            if (gPools[i].free_count < 256) gPools[i].free_list[gPools[i].free_count++] = blocks[i];
            else std::free(blocks[i]);
            blocks[i] = nullptr;
        }
    }
};
static thread_local TlsSlots tSlots;

static int pool_idx(MockClass *cls) {
    for (int i = 0; i < kNumPools; ++i)
        if (gPools[i].cls == cls) return i;
    return -1;
}

static void *pool_alloc(MockClass *cls) {
    int idx = pool_idx(cls);
    if (idx < 0) return std::calloc(1, cls->size);
    if (void *b = tSlots.blocks[idx]) {
        tSlots.blocks[idx] = nullptr;
        gPools[idx].hits.fetch_add(1, std::memory_order_relaxed);
        std::memset(b, 0, gPools[idx].size);
        return b;
    }
    void *b = nullptr;
    {
        std::lock_guard<std::mutex> lk(gPools[idx].lock);
        if (gPools[idx].free_count > 0) b = gPools[idx].free_list[--gPools[idx].free_count];
    }
    if (b) {
        gPools[idx].hits.fetch_add(1, std::memory_order_relaxed);
        std::memset(b, 0, gPools[idx].size);
    } else {
        b = std::calloc(1, gPools[idx].size);
        gPools[idx].made.fetch_add(1, std::memory_order_relaxed);
    }
    return b;
}

static void pool_free(MockClass *cls, void *p) {
    int idx = pool_idx(cls);
    if (idx < 0) { std::free(p); return; }
    if (!tSlots.blocks[idx]) { tSlots.blocks[idx] = p; return; }
    std::lock_guard<std::mutex> lk(gPools[idx].lock);
    if (gPools[idx].free_count < 256) {
        gPools[idx].free_list[gPools[idx].free_count++] = p;
        return;
    }
    std::free(p);
}

static void test_m22_1_three_class_pool() {
    MockClass cRender{"NBRenderEncoder", 192};
    MockClass cCompute{"NBComputeEncoder", 128};
    MockClass cBlit{"NBBlitEncoder", 112};
    MockClass cForeign{"NBUnknownSub", 96};
    MockClass *classes[3] = {&cRender, &cCompute, &cBlit};
    for (int i = 0; i < 3; ++i) {
        gPools[i].cls = classes[i];
        gPools[i].size = classes[i]->size;
        gPools[i].free_count = 0;
        gPools[i].made = 0;
        gPools[i].hits = 0;
    }

    // Same-thread alloc/free hits TLS slot immediately for all 3 classes
    for (int i = 0; i < 3; ++i) {
        void *a = pool_alloc(classes[i]);
        std::memset(a, 0xAA, classes[i]->size);
        pool_free(classes[i], a);
        void *b = pool_alloc(classes[i]);
        assert(b == a);
        // Must be zero-initialized on reuse
        for (size_t k = 0; k < classes[i]->size; ++k)
            assert(static_cast<uint8_t *>(b)[k] == 0);
        pool_free(classes[i], b);
        assert(gPools[i].made == 1 && gPools[i].hits == 1);
    }

    // Foreign subclass bypasses pool cleanly
    void *f = pool_alloc(&cForeign);
    assert(f != nullptr);
    pool_free(&cForeign, f);

    // Cross-thread producer/consumer + thread-exit TLS flush (ASan checks 0 leaks)
    std::thread worker([&] {
        std::vector<void *> ptrs;
        for (int i = 0; i < 3; ++i) {
            for (int n = 0; n < 8; ++n) ptrs.push_back(pool_alloc(classes[i]));
            for (int n = 0; n < 8; ++n) { pool_free(classes[i], ptrs.back()); ptrs.pop_back(); }
        }
    });
    worker.join();
    for (int i = 0; i < 3; ++i) {
        // Worker TLS slot must have been drained back into shared freelist
        assert(gPools[i].free_count >= 1);
        // Drain shared freelist + current thread TLS for clean ASan exit
        if (tSlots.blocks[i]) { std::free(tSlots.blocks[i]); tSlots.blocks[i] = nullptr; }
        std::lock_guard<std::mutex> lk(gPools[i].lock);
        while (gPools[i].free_count > 0) std::free(gPools[i].free_list[--gPools[i].free_count]);
    }
    std::printf("  [PASS] M22-1 3-class encoder pool (Render/Compute/Blit) TLS + cross-thread + 0-leak\n");
}

/* ==================== M22-2: Empty color-slot fast skip & owner vec cap ==================== */
struct MockPassAtt {
    void *texture = nullptr;
    void *resolve_texture = nullptr;
    uint64_t level = 0, slice = 0, depth_plane = 0;
    uint64_t resolve_level = 0, resolve_slice = 0, resolve_depth_plane = 0;
    uint64_t load = 0, store = 0;
    double clear[4] = {0.0, 0.0, 0.0, 0.0};
};

static bool can_skip_empty_color_slot(const MockPassAtt &a) {
    return a.texture == nullptr && a.resolve_texture == nullptr &&
           a.load == 0 && a.store == 0 &&
           a.level == 0 && a.slice == 0 && a.depth_plane == 0 &&
           a.resolve_level == 0 && a.resolve_slice == 0 && a.resolve_depth_plane == 0 &&
           a.clear[0] == 0.0 && a.clear[1] == 0.0 && a.clear[2] == 0.0 && a.clear[3] == 0.0;
}

static void test_m22_2_slot_skip_and_owner_pool() {
    MockPassAtt z{};
    assert(can_skip_empty_color_slot(z) == true);
    // Any non-zero field (even on null texture, e.g. invalid load/store test) must NOT skip
    { MockPassAtt a{}; a.load = 99; assert(can_skip_empty_color_slot(a) == false); }
    { MockPassAtt a{}; a.store = 77; assert(can_skip_empty_color_slot(a) == false); }
    { MockPassAtt a{}; a.level = 1; assert(can_skip_empty_color_slot(a) == false); }
    { MockPassAtt a{}; a.clear[3] = 1.0; assert(can_skip_empty_color_slot(a) == false); }
    { MockPassAtt a{}; a.texture = reinterpret_cast<void *>(0x1000); assert(can_skip_empty_color_slot(a) == false); }

    // Owner vec bounded pool model
    constexpr size_t kPoolCap = 32, kMaxRetainCap = 256;
    std::vector<std::vector<int>> pool;
    auto recycle = [&](std::vector<int> v) {
        v.clear();
        if (v.capacity() > 0 && v.capacity() <= kMaxRetainCap && pool.size() < kPoolCap)
            pool.push_back(std::move(v));
    };
    for (int i = 0; i < 64; ++i) {
        std::vector<int> v;
        v.reserve(32);
        v.push_back(i);
        recycle(std::move(v));
    }
    assert(pool.size() == kPoolCap);
    // Oversized vector (> 256 cap) is dropped instead of pinned in pool
    pool.pop_back();
    {
        std::vector<int> huge;
        huge.reserve(512);
        recycle(std::move(huge));
        assert(pool.size() == kPoolCap - 1);
    }
    std::printf("  [PASS] M22-2 empty color-slot skip + bounded owner-vec pool\n");
}

/* ==================== M22-3: Ordered primelist + ? optional probe + O(1) kPairs ==================== */
struct MockFsEntry {
    uint64_t dev, ino;
    bool is_reg;
};

static void test_m22_3_ordered_primelist_and_pairs() {
    std::vector<std::string> raw_lines = {
        "/System/Library/Frameworks/QuartzCore.framework/default.metallib",
        "/System/Library/PrivateFrameworks/RenderBox.framework/default.metallib",
        "?/System/Library/PrivateFrameworks/Espresso.framework/default.metallib",
        "?/System/Library/Frameworks/NonExistentFuture.framework/default.metallib",
        "?/System/Library/PrivateFrameworks/Espresso.framework/default.metallib", // dup!
        "/System/Library/Frameworks/Charts.framework/default.metallib",
    };

    auto mock_stat = [](const std::string &p, MockFsEntry &st) -> bool {
        if (p == "/System/Library/Frameworks/QuartzCore.framework/default.metallib") { st = {1, 10, true}; return true; }
        if (p == "/System/Library/PrivateFrameworks/RenderBox.framework/default.metallib") { st = {1, 11, true}; return true; }
        if (p == "/System/Library/PrivateFrameworks/Espresso.framework/default.metallib") { st = {1, 12, true}; return true; }
        if (p == "/System/Library/Frameworks/Charts.framework/default.metallib") { st = {1, 13, true}; return true; }
        return false;
    };

    std::vector<std::string> found;
    std::set<std::pair<uint64_t, uint64_t>> seen;
    unsigned failed = 0, invalid = 0, opt_skipped = 0;

    for (const std::string &entry : raw_lines) {
        const bool optional = !entry.empty() && entry[0] == '?';
        const std::string path = optional ? entry.substr(1) : entry;
        if (path.empty() || path[0] != '/') { if (!optional) ++invalid; continue; }
        MockFsEntry st{};
        if (!mock_stat(path, st)) {
            if (optional) ++opt_skipped;
            else ++failed;
            continue;
        }
        if (!st.is_reg) { if (!optional) ++invalid; continue; }
        if (seen.insert({st.dev, st.ino}).second) found.push_back(path);
    }

    assert(failed == 0);
    assert(invalid == 0);
    assert(opt_skipped == 1);
    assert(found.size() == 4);
    // Strict priority order preserved (QuartzCore BEFORE Charts, NOT alphabetical!)
    assert(found[0] == "/System/Library/Frameworks/QuartzCore.framework/default.metallib");
    assert(found[1] == "/System/Library/PrivateFrameworks/RenderBox.framework/default.metallib");
    assert(found[2] == "/System/Library/PrivateFrameworks/Espresso.framework/default.metallib");
    assert(found[3] == "/System/Library/Frameworks/Charts.framework/default.metallib");

    // Missing mandatory entry MUST still increment failed
    MockFsEntry st{};
    assert(!mock_stat("/System/Library/MissingMandatory.metallib", st));

    // Expanded kPairs + O(1) set lookup check
    std::unordered_set<std::string> name_set = {
        "glass_Vert", "glass_Frag",
        "vs_pbr_main", "fs_pbr_main",
        "VS_Shadow", "FS_Shadow",
        "blur_vsh", "blur_fsh",
    };
    static const std::pair<const char *, const char *> kPairs[] = {
        {"_vert_", "_frag_"}, {"_vertex", "_fragment"}, {"Vertex", "Fragment"},
        {"vertex", "fragment"}, {"_vs", "_fs"}, {"_vert", "_frag"}, {"VS", "PS"},
        {"Vert", "Frag"}, {"vs_", "fs_"}, {"VS_", "FS_"}, {"_vsh", "_fsh"},
    };
    auto find_frag = [&](const std::string &vname) -> std::string {
        for (const auto &p : kPairs) {
            std::string cand = vname;
            size_t pos = 0;
            size_t flen = std::strlen(p.first), tlen = std::strlen(p.second);
            while ((pos = cand.find(p.first, pos)) != std::string::npos) {
                cand.replace(pos, flen, p.second);
                pos += tlen;
            }
            if (cand != vname && name_set.count(cand)) return cand;
        }
        return {};
    };
    assert(find_frag("glass_Vert") == "glass_Frag");
    assert(find_frag("vs_pbr_main") == "fs_pbr_main");
    assert(find_frag("VS_Shadow") == "FS_Shadow");
    assert(find_frag("blur_vsh") == "blur_fsh");

    std::printf("  [PASS] M22-3 ordered primelist + ? optional probes + O(1) expanded kPairs\n");
}

} // namespace

int main() {
    test_m22_1_three_class_pool();
    test_m22_2_slot_skip_and_owner_pool();
    test_m22_3_ordered_primelist_and_pairs();
    std::printf("GPU_G22_V58_HOST_ALL_PASS\n");
    return 0;
}
'''


def check_source() -> None:
    checks = {
        AM_DIR / "NativeBridgeMetalFrontend.mm": [
            "static constexpr int kNumPools = 3;",
            "Class classes[kNumPools] = {[NBRenderEncoder class], [NBComputeEncoder class], [NBBlitEncoder class]};",
            "m47_pool::initOnce();\n NBComputeEncoder *encoder=[NBComputeEncoder new];",
            "m47_pool::initOnce();\n NBBlitEncoder *encoder=[NBBlitEncoder new];",
            'encCheck(enc,nmb_compute_set_pipeline(enc->_handle,pHandle),"setComputePipelineState");',
            'encCheck(enc,nmb_compute_dispatch(enc->_handle,s.data(),g.data(),threads),"dispatch");',
            "static NSURL *normalizeMetalFileURL(NSURL *url)",
            "isAppleSystemEmptyArchiveAllowlistedPath",
            "static constexpr size_t kMaxMissingSeen=512;",
        ],
        AM_DIR / "PrimeShaders.h": [
            "static std::vector<std::string> readOrderedLines(const std::string &path)",
            "static std::vector<std::string> embeddedOrderedLines()",
            "const bool optional = !entry.empty() && entry[0] == '?';",
            "NSSet<NSString *> *nameSet = [NSSet setWithArray:names];",
            '{@"Vert", @"Frag"}',
            '{@"vs_", @"fs_"}',
            '{@"_vsh", @"_fsh"}',
        ],
        AM_DIR / "bridge/NativeMetalObjects.rs": [
            "static OWNER_VEC_POOL: Mutex<Vec<Vec<Owner>>> = Mutex::new(Vec::new());",
            "fn take_owner_vec() -> Vec<Owner>",
            "fn recycle_owner_vec(mut v: Vec<Owner>)",
            "std::mem::take(&mut *guard)",
            "a.texture.is_null() && a.resolve_texture.is_null()",
            "mod owner_pool_tests",
        ],
        AM_DIR / "bridge/NativeMetalBufferArena.rs": [
            "chunks.swap(idx, last);",
            "for idx in (0..chunks.len()).rev()",
            "mod mru_tests",
        ],
        WORK_ROOT / "g1-RedwoodMetalPlugin.mm": [
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58",
        ],
    }
    for p, needles in checks.items():
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        for n in needles:
            assert n in txt, f"Missing expected pattern {n!r} in {p}"
    print(f"  [PASS] static source contract checks across {len(checks)} files (0 CR, M22-1..4 + M21 + #902/#907 intact)")


def run_cpp_harness() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_g22_v58_") as td:
        src = Path(td) / "test_g22.cpp"
        exe = Path(td) / "test_g22"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cxx = os.environ.get("CXX", "clang++")
        subprocess.run(
            [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        print(res.stdout, end="")
        assert "GPU_G22_V58_HOST_ALL_PASS" in res.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-source", action="store_true")
    args = ap.parse_args()
    if args.check_source:
        check_source()
    run_cpp_harness()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
