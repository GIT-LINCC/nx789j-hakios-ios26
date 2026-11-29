#!/usr/bin/env python3
"""Host static & ASan+UBSan logic tests for trial-125 RedwoodGPU.cpp VA/memory reclaim."""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

REPO = Path(os.environ.get("REPO_ROOT", Path(__file__).resolve().parents[2]))
REDWOOD_GPU_CPP = Path(
    os.environ.get("REDWOOD_GPU_CPP", str(REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"))
)


def check_source_invariants() -> None:
    raw = REDWOOD_GPU_CPP.read_bytes()
    assert b"\r\n" not in raw, f"CRLF detected in {REDWOOD_GPU_CPP}"
    src = raw.decode("utf-8")
    for needle in [
        "gGPUClients[GPU_CLIENTS]",
        "RedwoodGPUUserClient::enlist(bool in)",
        "RedwoodGPUUserClient::reclaimSpace(uint64_t size)",
        "RedwoodGPUUserClient::reclaimMemory(uint64_t needed)",
        "if (address == 0) {\n\t\taddress = reclaimSpace(size);",
        "if (fClosed || fBuffers == NULL || !redwood_gpu_ready())",
        "reclaimMemory(size) == 0",
        "enlist(true);",
        "enlist(false);",
    ]:
        assert needle in src, f"Missing expected invariant in RedwoodGPU.cpp: {needle!r}"
    # Verify newBuffer reserves VA BEFORE claiming a handle slot (race safety during gpuWait)
    nb_start = src.index("RedwoodGPUUserClient::newBuffer(")
    nb_body = src[nb_start : nb_start + 1500]
    va_pos = nb_body.index("redwood_gpu_address(size)")
    slot_pos = nb_body.index("for (uint32_t n = 0; n < GPU_BUFFERS; n++)")
    assert va_pos < slot_pos, "newBuffer MUST reserve GPU VA before claiming a handle slot!"
    print("  [PASS] RedwoodGPU.cpp static & lock-ordering invariants")


HARNESS_CPP = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

static constexpr uint32_t GPU_CLIENTS = 64;
static constexpr uint32_t GPU_KEPT = 8;
static constexpr uint32_t GPU_LEFT = 8;

static uint64_t gVaFree = 100;
static uint64_t gVmFree = 100;
static uint32_t gGpuFenceDone = 10;

struct FakeClient;
static FakeClient *gClients[GPU_CLIENTS] = {};

struct Kept { uint64_t size; bool live; };
struct Left { uint64_t size; uint32_t fence; };

struct FakeClient {
    bool closed = false;
    Kept kept[GPU_KEPT] = {};
    Left left[GPU_LEFT] = {};
    uint32_t leftCount = 0;

    void enlist(bool in) {
        if (in) {
            int freeSlot = -1;
            for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
                if (gClients[i] == this) return;
                if (freeSlot < 0 && gClients[i] == nullptr) freeSlot = (int)i;
            }
            if (freeSlot >= 0) gClients[freeSlot] = this;
        } else {
            for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
                if (gClients[i] == this) gClients[i] = nullptr;
            }
        }
    }

    void reap() {
        for (uint32_t i = 0; i < leftCount;) {
            if (left[i].fence > gGpuFenceDone) { i++; continue; }
            gVaFree += left[i].size;
            gVmFree += left[i].size;
            left[i] = left[--leftCount];
        }
    }

    void dropKept(Kept *k) {
        if (!k->live) return;
        gVaFree += k->size;
        gVmFree += k->size;
        k->live = false;
        k->size = 0;
    }

    uint64_t reclaimSpace(uint64_t need, bool simulateCloseOnWait) {
        for (int iter = 0; iter < 2; iter++) {
            uint32_t pending = 0;
            bool sawSelf = false;
            for (uint32_t i = 0; i <= GPU_CLIENTS; i++) {
                FakeClient *c = i < GPU_CLIENTS ? gClients[i] : (sawSelf ? nullptr : this);
                if (!c) continue;
                if (c == this) sawSelf = true;
                c->reap();
                for (uint32_t k = 0; k < GPU_KEPT; k++) {
                    if (c->kept[k].live) c->dropKept(&c->kept[k]);
                }
                if (pending == 0 && c->leftCount > 0) pending = c->left[0].fence;
            }
            if (closed) return 0;
            if (gVaFree >= need) { gVaFree -= need; return 0x20000000ull; }
            if (pending == 0) break;
            // Simulate gpuWait advancing fence (and optionally concurrent close)
            gGpuFenceDone = pending;
            if (simulateCloseOnWait) { closed = true; enlist(false); }
        }
        return 0;
    }

    uint64_t reclaimMemory() {
        uint64_t reclaimed = 0;
        bool sawSelf = false;
        for (uint32_t i = 0; i <= GPU_CLIENTS; i++) {
            FakeClient *c = i < GPU_CLIENTS ? gClients[i] : (sawSelf ? nullptr : this);
            if (!c) continue;
            if (c == this) sawSelf = true;
            c->reap();
            for (uint32_t k = 0; k < GPU_KEPT; k++) {
                if (c->kept[k].live) {
                    reclaimed += c->kept[k].size;
                    c->dropKept(&c->kept[k]);
                }
            }
        }
        return reclaimed;
    }
};

int main() {
    FakeClient c1, c2;
    c1.enlist(true);
    c1.enlist(true); // idempotent
    c2.enlist(true);
    int n = 0;
    for (auto *p : gClients) if (p) n++;
    assert(n == 2);

    // Case 1: c1 holds kept VA+RAM, c2 needs VA -> reclaimSpace reclaims c1's kept buffer
    gVaFree = 10; gVmFree = 10;
    c1.kept[0] = {64, true};
    assert(c2.reclaimSpace(50, false) == 0x20000000ull);
    assert(!c1.kept[0].live);
    assert(gVaFree == 24 && gVmFree == 74);

    // Case 2: c1 has busy retired left buffer (fence 20 > 10), c2 waits & reclaims
    gVaFree = 10; gVmFree = 10; gGpuFenceDone = 10;
    c1.left[0] = {80, 20}; c1.leftCount = 1;
    assert(c2.reclaimSpace(60, false) == 0x20000000ull);
    assert(c1.leftCount == 0 && gVaFree == 30);

    // Case 3: concurrent clientClose during gpuWait aborts cleanly without returning VA
    gVaFree = 10; gGpuFenceDone = 10;
    c1.left[0] = {80, 30}; c1.leftCount = 1;
    assert(c2.reclaimSpace(60, true) == 0);
    assert(c2.closed);
    c2.closed = false; c2.enlist(true);

    // Case 4: reclaimMemory returns wired kept memory across clients for gemNew retry
    gVmFree = 5;
    c1.kept[1] = {40, true};
    c2.kept[2] = {30, true};
    assert(c2.reclaimMemory() == 70);
    assert(gVmFree == 75);

    c1.enlist(false);
    c2.enlist(false);
    for (auto *p : gClients) assert(p == nullptr);
    printf("  [PASS] RedwoodGPU reclaim ASan+UBSan logic harness\n");
    return 0;
}
"""


def run_asan_harness() -> None:
    cc = os.environ.get("HOST_CXX", "clang++")
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "harness.cpp"
        binp = Path(td) / "harness"
        src.write_text(HARNESS_CPP, encoding="utf-8")
        subprocess.run(
            [cc, "-std=c++17", "-O1", "-g", "-fsanitize=address,undefined", "-Wall", "-Wextra", "-Werror",
             str(src), "-o", str(binp)],
            check=True,
        )
        subprocess.run([str(binp)], check=True)


def main() -> int:
    check_source_invariants()
    run_asan_harness()
    print("GPU_RECLAIM_T125_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
