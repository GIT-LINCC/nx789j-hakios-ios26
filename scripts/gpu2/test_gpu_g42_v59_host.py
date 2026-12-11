#!/usr/bin/env python3
"""Dual-compiler (Clang + GCC) ASan+UBSan+TSan host test suite for M42-1 private GL primitive lowering."""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_metal_g42_v59 as g42

TEST_CPP = r"""
#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <thread>
#include <vector>

""" + g42.M42_PURE_HELPERS + r"""

static void test_unindexed_fan() {
    std::vector<uint16_t> sfan((kM42StaticFanMaxVerts - 2u) * 3u, 0);
    m42FillStaticFanU16(sfan.data(), kM42StaticFanMaxVerts);
    // Quad (4 verts): (0,1,2), (0,2,3)
    assert(sfan[0] == 0 && sfan[1] == 1 && sfan[2] == 2);
    assert(sfan[3] == 0 && sfan[4] == 2 && sfan[5] == 3);
    // Last triangle: (0, 4094, 4095)
    size_t last = sfan.size() - 3;
    assert(sfan[last] == 0 && sfan[last + 1] == 4094 && sfan[last + 2] == 4095);

    std::vector<uint32_t> out;
    assert(!m42BuildUnindexedFanU32(0, 0, out));
    assert(!m42BuildUnindexedFanU32(1, 0, out));
    assert(!m42BuildUnindexedFanU32(2, 0, out));
    assert(m42BuildUnindexedFanU32(4, 10, out));
    assert((out == std::vector<uint32_t>{10, 11, 12, 10, 12, 13}));
    assert(!m42BuildUnindexedFanU32(kM42MaxExpandedVerts + 1u, 0, out));
}

static void test_unindexed_line_loop() {
    std::vector<uint32_t> out;
    assert(!m42BuildUnindexedLineLoopU32(0, 0, out));
    assert(!m42BuildUnindexedLineLoopU32(1, 0, out));
    assert(m42BuildUnindexedLineLoopU32(2, 5, out));
    assert((out == std::vector<uint32_t>{5, 6, 5}));
    assert(m42BuildUnindexedLineLoopU32(4, 0, out));
    assert((out == std::vector<uint32_t>{0, 1, 2, 3, 0}));
}

static void test_indexed_fan_and_restart() {
    uint16_t src[] = {10, 11, 12, 13, 0xffff, 20, 21, 0xffff, 30, 31, 32};
    std::vector<uint32_t> out;
    uint64_t mtlPrim = 0;
    assert(m42ExpandIndexedGlPrimitive(kM42PrimitiveTriangleFan, false, src, sizeof(src), 0, 11, out, &mtlPrim));
    assert(mtlPrim == 3ull);
    assert((out == std::vector<uint32_t>{10, 11, 12, 10, 12, 13, 30, 31, 32}));

    // OOB & null guards
    assert(!m42ExpandIndexedGlPrimitive(kM42PrimitiveTriangleFan, false, nullptr, 16, 0, 4, out, &mtlPrim));
    assert(!m42ExpandIndexedGlPrimitive(kM42PrimitiveTriangleFan, false, src, sizeof(src), 2, 11, out, &mtlPrim));
    assert(!m42ExpandIndexedGlPrimitive(3ull, false, src, sizeof(src), 0, 4, out, &mtlPrim));
}

static void test_indexed_line_loop_and_restart() {
    uint32_t src[] = {1, 2, 3, 0xffffffffu, 9, 0xffffffffu, 4, 5};
    std::vector<uint32_t> out;
    uint64_t mtlPrim = 0;
    assert(m42ExpandIndexedGlPrimitive(kM42PrimitiveLineLoop, true, src, sizeof(src), 0, 8, out, &mtlPrim));
    assert(mtlPrim == 2ull);
    assert((out == std::vector<uint32_t>{1, 2, 3, 1, 0xffffffffu, 4, 5, 4}));
}

static void test_concurrent_tsan() {
    std::vector<std::thread> ts;
    for (int t = 0; t < 4; ++t) {
        ts.emplace_back([t]() {
            for (int r = 0; r < 500; ++r) {
                uint16_t src[4] = {(uint16_t)(t + r), 1, 2, 3};
                std::vector<uint32_t> out;
                uint64_t prim = 0;
                assert(m42ExpandIndexedGlPrimitive(kM42PrimitiveTriangleFan, false, src, sizeof(src), 0, 4, out, &prim));
                assert(out.size() == 6);
            }
        });
    }
    for (auto &th : ts) th.join();
}

int main() {
    test_unindexed_fan();
    test_unindexed_line_loop();
    test_indexed_fan_and_restart();
    test_indexed_line_loop_and_restart();
    test_concurrent_tsan();
    std::cout << "M42_HOST_TESTS_ALL_PASS\n";
    return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="m42_host_") as td:
        src = Path(td) / "test_m42.cpp"
        src.write_text(TEST_CPP, encoding="utf-8")
        combos = [
            ("clang++", ["-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-pthread"]),
            ("g++", ["-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-pthread"]),
            ("clang++", ["-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=thread", "-pthread"]),
        ]
        for cc, flags in combos:
            out = Path(td) / f"bin_{cc}_{len(flags)}_{flags[-2].replace('=', '_')}"
            r = subprocess.run([cc, *flags, str(src), "-o", str(out)], capture_output=True, text=True)
            assert r.returncode == 0, f"{cc} compile failed:\n{r.stderr}"
            r2 = subprocess.run([str(out)], capture_output=True, text=True)
            assert r2.returncode == 0 and "M42_HOST_TESTS_ALL_PASS" in r2.stdout, f"{cc} run failed:\n{r2.stdout}\n{r2.stderr}"
            print(f"  PASS {cc} {flags[-2]}", flush=True)
    print("TEST_GPU_G42_V59_HOST_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
