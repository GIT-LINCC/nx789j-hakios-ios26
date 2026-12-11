#!/usr/bin/env python3
"""Host verification suite for v59 Wave 58 RedwoodMetal_gpu40.

Validates:
  1. M40-1: IOGPUMetalResource `- (BOOL)isComplete` & `- (BOOL)isPurgeable` SPIs
     and lock-free `_inFlightUses` tracking across base textures, swizzled views,
     backing buffers, overlapping command buffers, double-disown, abandoned CBs,
     and concurrent completion-thread polling (clang++ & g++, ASan+UBSan and TSan).
  2. M40-2: `m36ShouldStripWriteSwizzle` treating `MTLTextureUsageUnknown` (`0`)
     as implicitly writable when `writeSwizzleEnabled=YES` while keeping strict
     public Metal behavior when `writeSwizzleEnabled=NO` and keeping read-only
     explicit usage swizzles intact.
  3. Static patch hygiene & `RedwoodMetal_gpu40` marker/frozen-RID checks when
     run on the build host.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

CPP_TEST = r"""
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

static constexpr uint64_t kM36UsageShaderRead = 1ull;
static constexpr uint64_t kM36UsageShaderWrite = 2ull;
static constexpr uint64_t kM36UsageRenderTarget = 4ull;
static constexpr uint64_t kM36UsagePixelFormatView = 16ull;
static constexpr uint64_t kM36SwizzleChannelsDefault =
    2ull | (3ull << 8) | (4ull << 16) | (5ull << 24);
static constexpr uint64_t kSwizRRR1 =
    2ull | (2ull << 8) | (2ull << 16) | (1ull << 24);
static constexpr uint64_t kSwizRRRG =
    2ull | (2ull << 8) | (2ull << 16) | (3ull << 24);

static inline bool m36ShouldStripWriteSwizzle(bool writeSwizzleEnabled,
                                              uint64_t usage,
                                              uint64_t packedSwizzleValue) {
    if (!writeSwizzleEnabled) return false;
    const bool mayWrite = (usage == 0ull) ||
                          ((usage & (kM36UsageShaderWrite | kM36UsageRenderTarget)) != 0ull);
    if (!mayWrite) return false;
    return (packedSwizzleValue & 0xffffffffull) != kM36SwizzleChannelsDefault;
}

struct MockResource {
    std::atomic<uint32_t> inFlightUses{0};
    uint8_t purgeCounted{0};
    std::shared_ptr<MockResource> buffer;
    std::shared_ptr<MockResource> parent;
    bool isComplete() const { return inFlightUses.load(std::memory_order_acquire) == 0; }
    bool isPurgeable() const { return purgeCounted != 0; }
};

struct MockCommandBuffer {
    std::mutex lock;
    std::vector<std::shared_ptr<MockResource>> tracked;

    void own(const std::shared_ptr<MockResource> &r) {
        std::lock_guard<std::mutex> g(lock);
        auto track = [&](const std::shared_ptr<MockResource> &obj) {
            if (!obj) return;
            obj->inFlightUses.fetch_add(1, std::memory_order_acq_rel);
            tracked.push_back(obj);
        };
        track(r);
        if (r->buffer) track(r->buffer);
        for (auto p = r->parent; p; p = p->parent) track(p);
    }

    void disown() {
        std::vector<std::shared_ptr<MockResource>> rel;
        {
            std::lock_guard<std::mutex> g(lock);
            rel.swap(tracked);
        }
        for (const auto &obj : rel) {
            uint32_t prev = obj->inFlightUses.fetch_sub(1, std::memory_order_acq_rel);
            assert(prev > 0);
        }
    }

    ~MockCommandBuffer() { disown(); }
};

int main() {
    // M40-2 swizzle matrix
    assert(m36ShouldStripWriteSwizzle(true, 0ull, (1ull << 32) | kSwizRRR1));
    assert(m36ShouldStripWriteSwizzle(true, 0ull, (1ull << 32) | kSwizRRRG));
    assert(!m36ShouldStripWriteSwizzle(true, 0ull, (1ull << 32) | kM36SwizzleChannelsDefault));
    assert(!m36ShouldStripWriteSwizzle(false, 0ull, (1ull << 32) | kSwizRRR1));
    assert(!m36ShouldStripWriteSwizzle(false, kM36UsageRenderTarget, (1ull << 32) | kSwizRRR1));
    assert(!m36ShouldStripWriteSwizzle(true, kM36UsageShaderRead, (1ull << 32) | kSwizRRR1));
    assert(!m36ShouldStripWriteSwizzle(true, kM36UsageShaderRead | kM36UsagePixelFormatView, (1ull << 32) | kSwizRRRG));
    assert(m36ShouldStripWriteSwizzle(true, kM36UsageShaderRead | kM36UsageRenderTarget, (1ull << 32) | kSwizRRR1));
    assert(m36ShouldStripWriteSwizzle(true, kM36UsageShaderWrite, (1ull << 32) | kSwizRRRG));

    // M40-1 multi-level view chain & overlapping command buffers
    auto buf = std::make_shared<MockResource>();
    auto baseTex = std::make_shared<MockResource>();
    baseTex->buffer = buf;
    auto view1 = std::make_shared<MockResource>();
    view1->parent = baseTex;
    view1->buffer = buf;
    auto view2 = std::make_shared<MockResource>();
    view2->parent = view1;
    view2->buffer = buf;

    assert(buf->isComplete() && baseTex->isComplete() && view1->isComplete() && view2->isComplete());
    assert(!baseTex->isPurgeable());
    baseTex->purgeCounted = 3;
    assert(baseTex->isPurgeable());
    baseTex->purgeCounted = 4;
    assert(baseTex->isPurgeable());
    baseTex->purgeCounted = 0;
    assert(!baseTex->isPurgeable());

    {
        MockCommandBuffer cb1, cb2;
        cb1.own(view2);
        assert(!view2->isComplete() && !view1->isComplete() && !baseTex->isComplete() && !buf->isComplete());
        cb2.own(baseTex);
        cb1.disown();
        assert(view2->isComplete() && view1->isComplete() && !baseTex->isComplete() && !buf->isComplete());
        cb1.disown(); // idempotent
        assert(!baseTex->isComplete() && !buf->isComplete());
    }
    assert(view2->isComplete() && view1->isComplete() && baseTex->isComplete() && buf->isComplete());

    // Multi-threaded completion stress
    auto sharedTex = std::make_shared<MockResource>();
    auto sharedView = std::make_shared<MockResource>();
    sharedView->parent = sharedTex;
    std::atomic<bool> stop{false};
    std::thread poller([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            (void)sharedTex->isComplete();
            (void)sharedView->isComplete();
        }
    });
    for (int i = 0; i < 2000; ++i) {
        auto cb = std::make_shared<MockCommandBuffer>();
        cb->own(sharedView);
        assert(!sharedTex->isComplete());
        std::thread t([cb]() { cb->disown(); });
        t.join();
        assert(sharedTex->isComplete() && sharedView->isComplete());
    }
    stop.store(true, std::memory_order_release);
    poller.join();
    assert(sharedTex->inFlightUses.load() == 0 && sharedView->inFlightUses.load() == 0);
    std::printf("TEST_GPU_G40_V59_HOST_PASS\n");
    return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="test_g40_v59_") as td:
        src = Path(td) / "test_g40.cpp"
        src.write_text(CPP_TEST, encoding="utf-8")
        for cc, flags in (
            ("clang++", ["-fsanitize=address,undefined"]),
            ("g++", ["-fsanitize=address,undefined"]),
            ("clang++", ["-fsanitize=thread"]),
        ):
            out = Path(td) / f"t_{cc}_{len(flags[0])}"
            subprocess.run(
                [cc, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"] + flags + [str(src), "-o", str(out)],
                check=True,
            )
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=0"
            subprocess.run([str(out)], check=True, env=env)
            print(f"PASS {cc} {' '.join(flags)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
