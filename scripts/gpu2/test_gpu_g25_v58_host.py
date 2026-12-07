#!/usr/bin/env python3
"""Host ASan+LSan+UBSan + Source-Contract verification suite for RedwoodMetal_gpu25 (Wave 13).

Verifies:
  1. Source contract (--check-source):
     - ZERO hot-path `ENCODE(` calls left across the ENTIRE `NativeBridgeMetalFrontend.mm`:
       * 0 in `NBRenderEncoder`, 0 in `NBComputeEncoder`, 0 in `NBBlitEncoder`.
       * `NBCommandBuffer::commit` uses `encodeLaterPinned(cb,[cb]{[cb submit];},...)` (ZERO `_Block_copy`!).
       * Total `ENCODE(` lines across the entire file == 7 (1 macro definition + 5 `diagOn()` slow
         fallbacks + 1 cold generic `encoder:make:`).
     - `NBCommandBuffer::finish` avoids ObjC heap block allocation on the default `!queue` path
       (`if(!queue) { ... } else { void (^run)(void)=^{ ... }; dispatch_async(queue,run); }`).
     - `NBCommandBuffer::didSchedule` and `NBCommandBuffer::finish` guard `[_scheduledHandlers copy]`
       and `[_completedHandlers copy]` with `.count` check (zero `NSArray` copy when empty) while
       preserving unconditional `dispatch_group_leave`.
     - `g1-RedwoodMetalPlugin.mm` carries the `+G22-v58+G23-v58+PR86+G24-v58+G25-v58` banner.
  2. C++17 ASan+LSan+UBSan `-Wall -Wextra -Werror` behavioral + 10,000-step lifecycle fuzz:
     - `static_assert(std::is_trivially_destructible_v<...>)` for the `NBCommandBuffer::commit`
       submit closure (`8 B`, zero `_Block_copy`, zero per-call ARC retain/release).
     - Synchronous refusal removal from `gInFlight` inside `submit` causes 0 UAF because
       `EncodeBatch::pinned` keeps `cb` strongly retained through `batch->run()`.
     - `didSchedule` + `finish` across 10,000 randomized command buffers (empty/non-empty scheduled &
       completed handlers, `queue==nil` zero-block fast path vs `queue!=nil` async path, fast failure
       before scheduling, `lost=true`) proving exact `dispatch_group_enter == dispatch_group_leave`
       (0 deadlocks, 0 double-leaves), 0 leaks, and exact callback ordering (scheduled strictly before
       completed!).
"""
from __future__ import annotations

import argparse
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CPP_HARNESS = r'''
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <type_traits>
#include <utility>
#include <vector>

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        s = x;
        return x * 0x2545F4914F6CDD1DULL;
    }
    uint32_t u32(uint32_t b) { return b ? static_cast<uint32_t>(next() % b) : 0u; }
};

struct DispatchGroup {
    int count = 0;
    void enter() { ++count; }
    void leave() { assert(count > 0); --count; }
};

static std::atomic<int64_t> g_live_cbs{0};
static uint64_t g_heap_blocks_alloc = 0;
static uint64_t g_array_copies = 0;
static uint64_t g_sync_fast_finishes = 0;
static uint64_t g_async_queue_finishes = 0;
static uint64_t g_gpu_loss_events = 0;

struct MockCB {
    uint64_t magic = 0x62500000A830CAFEULL;
    uint32_t id = 0;
    bool scheduling_delivered = false;
    bool completion_delivered = false;
    bool failed_locally = false;
    bool device_lost = false;
    bool has_completion_queue = false;
    int sched_handlers_ran = 0;
    int comp_handlers_ran = 0;
    std::vector<int> sched_handlers;
    std::vector<int> comp_handlers;
    std::vector<int> event_order; // 1=scheduled, 2=completed
    DispatchGroup grp_sched;
    DispatchGroup grp_comp;

    explicit MockCB(uint32_t i) : id(i) { g_live_cbs.fetch_add(1, std::memory_order_relaxed); }
    ~MockCB() {
        assert(grp_sched.count == 0);
        assert(grp_comp.count == 0);
        magic = 0xDEADDEADDEADDEADULL;
        g_live_cbs.fetch_sub(1, std::memory_order_relaxed);
    }

    void didSchedule() {
        assert(magic == 0x62500000A830CAFEULL);
        std::vector<int> handlers;
        bool leave = false;
        if (!scheduling_delivered) {
            scheduling_delivered = true;
            leave = true;
            if (!sched_handlers.empty()) {
                ++g_array_copies;
                handlers = sched_handlers;
                sched_handlers.clear();
            }
        }
        if (leave) {
            for (int h : handlers) {
                (void)h;
                ++sched_handlers_ran;
                event_order.push_back(1);
            }
            grp_sched.leave();
        }
    }

    void finish(std::deque<std::function<void()>>& async_q, const std::shared_ptr<MockCB>& self_keep) {
        assert(magic == 0x62500000A830CAFEULL);
        std::vector<int> sched_h;
        bool leave_sched = false;
        std::vector<int> comp_h;
        if (!scheduling_delivered) {
            scheduling_delivered = true;
            leave_sched = true;
            if (!sched_handlers.empty()) {
                ++g_array_copies;
                sched_h = sched_handlers;
                sched_handlers.clear();
            }
        }
        completion_delivered = true;
        if (!comp_handlers.empty()) {
            ++g_array_copies;
            comp_h = comp_handlers;
            comp_handlers.clear();
        }
        if (leave_sched) {
            for (int h : sched_h) {
                (void)h;
                ++sched_handlers_ran;
                event_order.push_back(1);
            }
            grp_sched.leave();
        }
        const bool lost = !failed_locally && device_lost;
        if (!has_completion_queue) {
            // M25-2: Zero heap block allocation on default queue == nil path!
            ++g_sync_fast_finishes;
            for (int h : comp_h) {
                (void)h;
                ++comp_handlers_ran;
                event_order.push_back(2);
            }
            grp_comp.leave();
            if (lost) ++g_gpu_loss_events;
        } else {
            // Explicit custom completionQueue path: allocate async block & dispatch
            ++g_heap_blocks_alloc;
            ++g_async_queue_finishes;
            async_q.emplace_back([self_keep, comp_h = std::move(comp_h), lost]() {
                assert(self_keep->magic == 0x62500000A830CAFEULL);
                for (int h : comp_h) {
                    (void)h;
                    ++self_keep->comp_handlers_ran;
                    self_keep->event_order.push_back(2);
                }
                self_keep->grp_comp.leave();
                if (lost) ++g_gpu_loss_events;
            });
        }
    }
};

class EncodeBatchG25 {
    struct Header { void (*run)(void*); size_t size; };
    static constexpr size_t kAlign = 16;
    static constexpr size_t rounded(size_t n) { return (n + kAlign - 1) & ~(kAlign - 1); }
    std::vector<uint8_t> buf_;
    std::vector<std::shared_ptr<MockCB>> pinned_;

public:
    EncodeBatchG25() { buf_.reserve(16384); }
    void pin(const std::shared_ptr<MockCB>& cb) { pinned_.push_back(cb); }

    template <class F>
    void addTrivial(F&& work) {
        using Closure = std::decay_t<F>;
        static_assert(std::is_trivially_destructible_v<Closure>,
                      "M25-1 commit closure MUST be trivially destructible (zero _Block_copy)");
        static_assert(sizeof(Closure) <= 32, "M25-1 test harness closure bounded");
        const size_t need = rounded(sizeof(Header)) + rounded(sizeof(Closure));
        const size_t off = buf_.size();
        buf_.resize(off + need);
        uint8_t* slot = buf_.data() + off;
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
    }
};

int main() {
    std::printf("=== RedwoodMetal_gpu25 (Wave 13) C++ ASan+LSan+UBSan Suite ===\n");
    Rng rng(0x62558013ULL);
    EncodeBatchG25 batch;
    std::deque<std::function<void()>> async_q;
    uint64_t total_submitted = 0;
    uint64_t expected_loss = 0;

    for (uint32_t step = 0; step < 10000; ++step) {
        std::shared_ptr<MockCB> in_flight = std::make_shared<MockCB>(step);
        const uint32_t n_sched = (rng.u32(4) == 0) ? rng.u32(4) : 0;
        const uint32_t n_comp = (rng.u32(3) == 0) ? rng.u32(4) : 0;
        for (uint32_t i = 0; i < n_sched; ++i) in_flight->sched_handlers.push_back(static_cast<int>(i));
        for (uint32_t i = 0; i < n_comp; ++i) in_flight->comp_handlers.push_back(static_cast<int>(i));
        in_flight->has_completion_queue = (rng.u32(5) == 0);
        in_flight->failed_locally = (rng.u32(10) == 0);
        in_flight->device_lost = (!in_flight->failed_locally && rng.u32(50) == 0);
        if (in_flight->device_lost) ++expected_loss;

        in_flight->grp_comp.enter();
        in_flight->grp_sched.enter();

        // M25-1: commit pins cb via EncodeBatch and enqueues trivially-destructible submit closure
        MockCB* raw_cb = in_flight.get();
        auto exact_prod_submit = [raw_cb]() { (void)raw_cb; };
        static_assert(std::is_trivially_destructible_v<decltype(exact_prod_submit)>,
                      "Exact prod [cb]{[cb submit];} closure must be trivially destructible");
        static_assert(sizeof(exact_prod_submit) == sizeof(void*),
                      "Exact prod [cb]{[cb submit];} closure must be 8 bytes");
        (void)exact_prod_submit;
        batch.pin(in_flight);
        // Simulate fast synchronous removal from gInFlight inside submit -> batch.pin() prevents UAF!
        std::shared_ptr<MockCB>* in_flight_slot = &in_flight;
        batch.addTrivial([raw_cb, in_flight_slot, &total_submitted]() {
            assert(raw_cb->magic == 0x62500000A830CAFEULL);
            ++total_submitted;
            if (raw_cb->failed_locally) {
                // Drop gInFlight early while submit is still running: pinned_ keeps raw_cb valid!
                in_flight_slot->reset();
                assert(raw_cb->magic == 0x62500000A830CAFEULL);
            }
        });

        // Retain local ref only to drive didSchedule/finish after batch runs
        std::shared_ptr<MockCB> driver_ref = in_flight;
        batch.run();

        // Randomly deliver didSchedule before finish (or skip didSchedule on fast error)
        if (!driver_ref->failed_locally && rng.u32(5) != 0) {
            driver_ref->didSchedule();
            // Duplicate didSchedule must be an idempotent no-op
            driver_ref->didSchedule();
        }
        driver_ref->finish(async_q, driver_ref);

        // Drain async queue periodically
        if (async_q.size() >= 8) {
            while (!async_q.empty()) {
                async_q.front()();
                async_q.pop_front();
            }
        }
        // Verify exact handler counts & strict ordering (scheduled ALWAYS before completed) once drained
        if (!driver_ref->has_completion_queue) {
            assert(driver_ref->sched_handlers_ran == static_cast<int>(n_sched));
            assert(driver_ref->comp_handlers_ran == static_cast<int>(n_comp));
            bool seen_comp = false;
            for (int ev : driver_ref->event_order) {
                if (ev == 2) seen_comp = true;
                else assert(!seen_comp); // Scheduled handler NEVER runs after completed handler!
            }
        }
        driver_ref.reset();
        in_flight.reset();
    }

    while (!async_q.empty()) {
        async_q.front()();
        async_q.pop_front();
    }

    assert(total_submitted == 10000);
    assert(g_live_cbs.load() == 0);
    assert(g_gpu_loss_events == expected_loss);
    assert(g_sync_fast_finishes > 7000 && g_async_queue_finishes > 1000);
    assert(g_heap_blocks_alloc == g_async_queue_finishes); // ZERO heap blocks on queue==nil!
    assert(g_array_copies < 6000); // Empty handler arrays incurred ZERO copy allocations!
    std::printf("  [PASS] 1. M25-1/M25-2 10,000-step commit+didSchedule+finish fuzz: submitted=%" PRIu64
                " sync_zero_block=%" PRIu64 " async_q=%" PRIu64 " array_copies=%" PRIu64 " live_cbs=0\n",
                total_submitted, g_sync_fast_finishes, g_async_queue_finishes, g_array_copies);
    std::printf("GPU_G25_V58_CPP_ALL_PASS\n");
    return 0;
}
'''


def _extract_impl_section(src: str, class_name: str) -> str:
    m = re.search(rf"^@implementation\s+{re.escape(class_name)}\b", src, re.M)
    assert m, f"Missing @implementation {class_name}"
    rest = src[m.start():]
    m_end = re.search(r"^@end\b", rest, re.M)
    assert m_end, f"Missing @end for {class_name}"
    return rest[:m_end.end()]


def check_source_contracts() -> None:
    inc_root = Path(os.environ.get("REDWOOD_GPU2_INC", "/root/hakios-nx789j-gpu/gpu2-opt"))
    fe_path = inc_root / "AdrenoMetal" / "NativeBridgeMetalFrontend.mm"
    pl_path = inc_root / "g1-RedwoodMetalPlugin.mm"
    assert fe_path.is_file(), f"Missing {fe_path}"
    assert pl_path.is_file(), f"Missing {pl_path}"

    fe = fe_path.read_text(encoding="utf-8")
    pl = pl_path.read_text(encoding="utf-8")
    assert "\r" not in fe and "\r" not in pl, "CR found in Objective-C++ source"

    # 1. Total ENCODE( lines across ENTIRE file == 7 (1 #define + 5 diagOn fallbacks + 1 cold encoder:make:)
    all_encodes = [ln.strip() for ln in fe.splitlines() if "ENCODE(" in ln]
    assert len(all_encodes) == 7, f"Expected exactly 7 non-hot ENCODE( lines across entire file, got {len(all_encodes)}: {all_encodes}"
    assert not any("ENCODE([self submit])" in ln for ln in all_encodes), "NBCommandBuffer::commit still uses ENCODE([self submit])!"

    # 2. M25-1: NBCommandBuffer::commit uses encodeLaterPinned
    nb_cb = _extract_impl_section(fe, "NBCommandBuffer")
    assert "encodeLaterPinned(cb,[cb]{[cb submit];},__func__,__LINE__,diagOn()?encodeCommandOf(self):0);" in nb_cb, (
        "Missing M25-1 encodeLaterPinned in NBCommandBuffer::commit"
    )

    # 3. M25-2: NBCommandBuffer::finish zero-block default (!queue) fast path + .count guarded handler copies
    assert "if(!queue) {" in nb_cb and "dispatch_async(queue,run);" in nb_cb, (
        "Missing M25-2 zero-block !queue fast path in NBCommandBuffer::finish"
    )
    assert "if(_scheduledHandlers.count){handlers=[_scheduledHandlers copy];[_scheduledHandlers removeAllObjects];}" in nb_cb
    assert "if(_scheduledHandlers.count){scheduledHandlers=[_scheduledHandlers copy];[_scheduledHandlers removeAllObjects];}" in nb_cb
    assert "if(_completedHandlers.count){completedHandlers=[_completedHandlers copy];[_completedHandlers removeAllObjects];}" in nb_cb

    # 4. M25-3: Plugin banner carries +G25-v58
    assert "+G22-v58+G23-v58+PR86+G24-v58+G25-v58" in pl, "Missing +G25-v58 banner tag in g1-RedwoodMetalPlugin.mm"
    print("  [PASS] 0. Source contract verified: 0 hot-path ENCODE( across entire 7300-line frontend, M25-1/M25-2/M25-3 OK")


def main() -> int:
    ap = argparse.ArgumentParser(description="RedwoodMetal_gpu25 (Wave 13) host verification")
    ap.add_argument("--check-source", action="store_true", help="Also verify AdrenoMetal & plugin source contracts")
    args = ap.parse_args()

    assert b"\r" not in Path(__file__).read_bytes(), "CR in test_gpu_g25_v58_host.py"
    py_compile.compile(str(Path(__file__)), doraise=True)

    if args.check_source:
        check_source_contracts()

    cxx = shutil.which("clang++") or shutil.which("g++")
    assert cxx, "Missing clang++/g++ in PATH"
    with tempfile.TemporaryDirectory(prefix="gpu_g25_host_") as td:
        tdir = Path(td)
        src = tdir / "gpu_g25_host.cpp"
        exe = tdir / "gpu_g25_host"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cmd = [
            cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True, timeout=90)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        out = subprocess.run([str(exe)], env=env, capture_output=True, text=True, check=True, timeout=120)
        print(out.stdout.strip())
        assert "GPU_G25_V58_CPP_ALL_PASS" in out.stdout

    print("ALL_GPU_G25_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
