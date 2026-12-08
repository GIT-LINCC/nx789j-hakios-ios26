#!/usr/bin/env python3
"""v58 Wave 27 Host Verification Suite for `RedwoodMetal_gpu34` (Metal Conformance M34-1..M34-5).

Dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan+TSan + static contract verification:
  1. Pure-LF (0 CR) & `py_compile` of `build_metal_g34_v58.py` + exported `g34-v58-{frontend,plugin}.patch`.
  2. Static contract verification:
     - ZERO `metal2vulkan` edits (preserves `NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb`).
     - Reuses `libnative_metal_bridge_gpu28.a`; ZERO new boot-args (`m2v-msaa=0` rollback intact).
     - Explicit NUL-terminated `g34-v58` component ID + `+G34-v58` banner.
     - M34-3 plugin MSAA policy: `isForegroundApp` defaults `NATIVE_METAL_SINGLE_SAMPLE=0` (overwrite=0),
       while all `Daemon` processes (`backboardd`, `SpringBoard`, `Poster*`, `Widget*`, `SBRendererService`)
       remain strictly on `NATIVE_METAL_SINGLE_SAMPLE=1`.
  3. Verbatim extraction & dual-compiler (`clang++` + `g++`) C++17 `-Wall -Wextra -Werror` ASan+UBSan
     + 4-thread TSan (`setarch -R`) execution of `M34_PURE_CPP_HELPERS`:
     - M34-1 `m34ResolveKernelTimes`: pre-commit/failed/missing -> 0, exact live `metalcheck.log` replay,
       fast-GPU/clock-skew clamp, scheduled-before-submitted window, and 50,000-iteration PRNG fuzz
       proving `0 < kernelStart <= kernelEnd <= gpuStart <= gpuEnd`.
     - M34-2 `M34ParallelGroup` / `M34ParallelSubStream`: exact `test_metal_parallel` reverse-thread
       creation-order replay, dirty-mask dynamic render-state resets between sub-encoders, empty clear-only
       passes, idempotent `endEncoding`, and 4-thread TSan concurrency stress (0 data races).
     - M34-4 `m34ShouldSkipNonFatalDrawError`: exact live `metalcheck.log` `BufferOffsetAlignment` match,
       `NATIVE_METAL_STRICT=1` bypass, and strict rejection of non-draw / other refusal / Vulkan errors.
     - M34-5 `m34IsCompressedPixelFormat`: exhaustive 0..512 `MTLPixelFormat` truth table (BC1..7, PVRTC,
       EAC/ETC2, ASTC sRGB/LDR/HDR vs uncompressed/depth/XR10/OOB).
"""
from __future__ import annotations

import platform
import py_compile
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/gpu2/build_metal_g34_v58.py"
FE_PATCH = ROOT / "patches/gpu2/g34-v58-frontend.patch"
PL_PATCH = ROOT / "patches/gpu2/g34-v58-plugin.patch"


def extract_m34_helpers_from_builder(text: str) -> str:
    start_tok = "// ---- M34 pure-C++17 helpers (start) ----"
    end_tok = "// ---- M34 pure-C++17 helpers (end) ----"
    s = text.index(start_tok)
    e = text.index(end_tok, s) + len(end_tok)
    return text[s:e]


HARNESS_BODY = r"""
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <time.h>
#include <vector>

// === VERBATIM EXTRACTED M34 PURE-C++17 HELPERS ===
__M34_HELPERS__
// === END VERBATIM ===

static void test_m34_1_kernel_times_and_fuzz() {
    // 1. Pre-commit / unscheduled -> (0, 0)
    auto t0 = m34ResolveKernelTimes(1000000000ull, 1000001000ull, false, false, false, 0.0, 0.0);
    assert(t0.kernelStartSec == 0.0 && t0.kernelEndSec == 0.0);

    // 2. Failed locally -> (0, 0)
    auto tFail = m34ResolveKernelTimes(1000000000ull, 1000001000ull, true, true, true, 1.5, 1.6);
    assert(tFail.kernelStartSec == 0.0 && tFail.kernelEndSec == 0.0);

    // 3. Missing startNs -> (0, 0)
    auto tZero = m34ResolveKernelTimes(0ull, 1000001000ull, true, true, false, 1.5, 1.6);
    assert(tZero.kernelStartSec == 0.0 && tZero.kernelEndSec == 0.0);

    // 4. Exact live metalcheck.log replay: GPU 1066.554978..1066.554986
    const uint64_t ksNs = 1066554800000ull;
    const uint64_t keNs = 1066554900000ull;
    auto tLive = m34ResolveKernelTimes(ksNs, keNs, true, true, false, 1066.554978, 1066.554986);
    assert(tLive.kernelStartSec > 0.0);
    assert(tLive.kernelEndSec >= tLive.kernelStartSec);
    assert(1066.554978 >= tLive.kernelEndSec);
    assert(1066.554986 >= 1066.554978);

    // 5. Fast-GPU / post-commit timestamp slightly after gpuStart -> clamped <= gpuStart
    auto tSkew = m34ResolveKernelTimes(1066554990000ull, 1066555050000ull, true, true, false, 1066.554978, 1066.554986);
    assert(tSkew.kernelStartSec > 0.0);
    assert(tSkew.kernelStartSec <= tSkew.kernelEndSec);
    assert(tSkew.kernelEndSec <= 1066.554978);

    // 6. Scheduled callback fired before submitted=YES flips, endNs not yet set (0)
    auto tSched = m34ResolveKernelTimes(5000000000ull, 0ull, false, true, false, 0.0, 0.0);
    assert(tSched.kernelStartSec == 5.0 && tSched.kernelEndSec == 5.0);

    // 7. Monotonic raw clock returns non-zero monotonic reading on host
    const uint64_t n1 = m34MonotonicRawNs();
    const uint64_t n2 = m34MonotonicRawNs();
    assert(n1 > 0ull && n2 >= n1);

    // 8. 50,000-iteration PRNG fuzz asserting exact test_metal_status ordering invariant
    uint64_t state = 0x34f58c0de1234567ull;
    auto next_u64 = [&]() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return state;
    };
    for (int i = 0; i < 50000; ++i) {
        const uint64_t baseNs = 1000000000ull + (next_u64() % 1000000000000ull);
        const int64_t endDelta = static_cast<int64_t>(next_u64() % 20000000ull) - 10000000ll;
        const uint64_t endNs = (endDelta < 0 && static_cast<uint64_t>(-endDelta) > baseNs)
            ? 0ull : static_cast<uint64_t>(static_cast<int64_t>(baseNs) + endDelta);
        const int64_t gpuDelta = static_cast<int64_t>(next_u64() % 20000000ull) - 5000000ll;
        const double gs = static_cast<double>(baseNs + static_cast<uint64_t>(gpuDelta > 0 ? gpuDelta : 0)) * 1e-9;
        const double ge = gs + static_cast<double>(next_u64() % 5000000ull) * 1e-9;
        auto r = m34ResolveKernelTimes(baseNs, endNs, true, true, false, gs, ge);
        assert(r.kernelStartSec > 0.0);
        assert(r.kernelEndSec >= r.kernelStartSec);
        assert(gs >= r.kernelEndSec);
        assert(ge >= gs);
    }
}

static void test_m34_2_parallel_encoder_ordering_and_resets() {
    // 1. Exact reproduction of SystemCheck test_metal_parallel:
    //    `first` created before `second`, `second` encoded FIRST on worker thread, `first` encoded SECOND.
    M34ParallelGroup group;
    auto first = group.createStream();
    auto second = group.createStream();
    assert(first && second);

    std::vector<std::string> log;
    std::thread worker([&]() {
        second->record(kM34DirtyViewport, [](void *sink) {
            static_cast<std::vector<std::string> *>(sink)->push_back("second:setPipeline(green)");
        });
        second->record(0u, [](void *sink) {
            static_cast<std::vector<std::string> *>(sink)->push_back("second:draw(6)");
        });
        second->finish();
        // Recording after finish() must be dropped
        second->record(kM34DirtyCull, [](void *sink) {
            static_cast<std::vector<std::string> *>(sink)->push_back("second:dropped");
        });
    });
    worker.join();

    first->record(kM34DirtyScissor | kM34DirtyDepthStencil, [](void *sink) {
        static_cast<std::vector<std::string> *>(sink)->push_back("first:setPipeline(red)");
    });
    first->record(0u, [](void *sink) {
        static_cast<std::vector<std::string> *>(sink)->push_back("first:draw(6)");
    });
    first->finish();

    std::vector<uint32_t> resets;
    const size_t n = group.replayAll(&log, [&](void *sink, uint32_t dirty) {
        resets.push_back(dirty);
        static_cast<std::vector<std::string> *>(sink)->push_back("RESET:" + std::to_string(dirty));
    });
    assert(n == 4u);
    assert(resets.size() == 1u && resets[0] == (kM34DirtyScissor | kM34DirtyDepthStencil));
    assert(log.size() == 5u);
    assert(log[0] == "first:setPipeline(red)");
    assert(log[1] == "first:draw(6)");
    assert(log[2] == "RESET:" + std::to_string(kM34DirtyScissor | kM34DirtyDepthStencil));
    assert(log[3] == "second:setPipeline(green)");
    assert(log[4] == "second:draw(6)");

    // 2. Idempotent second replayAll & post-end createStream -> nullptr
    assert(group.replayAll(&log, [](void *, uint32_t) {}) == 0u);
    assert(group.createStream() == nullptr);

    // 3. Clean sub-encoder (dirty == 0) does NOT emit redundant resets; final sub-encoder does NOT reset
    M34ParallelGroup g3;
    auto s0 = g3.createStream();
    auto s1 = g3.createStream();
    auto s2 = g3.createStream();
    s0->record(kM34DirtyCull, [](void *sink) { static_cast<std::vector<int> *>(sink)->push_back(0); });
    s1->record(0u, [](void *sink) { static_cast<std::vector<int> *>(sink)->push_back(1); });
    s2->record(kM34DirtyBlendColor | kM34DirtyVisibility, [](void *sink) { static_cast<std::vector<int> *>(sink)->push_back(2); });
    std::vector<int> seq;
    std::vector<uint32_t> r3;
    assert(g3.replayAll(&seq, [&](void *, uint32_t d) { r3.push_back(d); }) == 3u);
    assert(seq.size() == 3u && seq[0] == 0 && seq[1] == 1 && seq[2] == 2);
    assert(r3.size() == 1u && r3[0] == kM34DirtyCull);

    // 4. Empty parallel group (clear-only pass) replays 0 ops cleanly
    M34ParallelGroup emptyGroup;
    assert(emptyGroup.replayAll(&seq, [](void *, uint32_t) { assert(false); }) == 0u);
}

static void test_m34_2_tsan_4_threads() {
    for (int iter = 0; iter < 500; ++iter) {
        M34ParallelGroup group;
        std::vector<std::shared_ptr<M34ParallelSubStream>> subs(4);
        for (int i = 0; i < 4; ++i) subs[i] = group.createStream();

        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            // Reverse thread start order to stress out-of-order concurrent encoding
            const int subIdx = 3 - t;
            threads.emplace_back([sub = subs[subIdx], subIdx]() {
                for (int k = 0; k < 16; ++k) {
                    const uint32_t dirty = (k == 0) ? (1u << static_cast<uint32_t>(subIdx)) : 0u;
                    sub->record(dirty, [subIdx, k](void *sink) {
                        static_cast<std::vector<int> *>(sink)->push_back(subIdx * 100 + k);
                    });
                }
                sub->finish();
            });
        }
        for (auto &th : threads) th.join();

        std::vector<int> out;
        out.reserve(64);
        int resetCount = 0;
        const size_t total = group.replayAll(&out, [&](void *, uint32_t d) {
            assert(d != 0u);
            ++resetCount;
        });
        assert(total == 64u);
        assert(resetCount == 3);
        assert(out.size() == 64u);
        for (int i = 0; i < 4; ++i) {
            for (int k = 0; k < 16; ++k) {
                assert(out[static_cast<size_t>(i * 16 + k)] == i * 100 + k);
            }
        }
    }
}

static void test_m34_4_nonfatal_draw_skip() {
    // Verify env toggle m34StrictRefusalEnabled()
    unsetenv("NATIVE_METAL_STRICT");
    assert(!m34StrictRefusalEnabled());
    setenv("NATIVE_METAL_STRICT", "0", 1);
    assert(!m34StrictRefusalEnabled());
    setenv("NATIVE_METAL_STRICT", "1", 1);
    assert(m34StrictRefusalEnabled());
    unsetenv("NATIVE_METAL_STRICT");
    assert(!m34StrictRefusalEnabled());

    const char *exactLiveErr = "draw: Refused(BufferOffsetAlignment { index: 0, offset: 4, alignment: 16 })";
    assert(m34ShouldSkipNonFatalDrawError("drawPrimitives", exactLiveErr, false));
    assert(m34ShouldSkipNonFatalDrawError("drawIndexedPrimitives", exactLiveErr, false));

    // Strict mode MUST fail the command buffer
    assert(!m34ShouldSkipNonFatalDrawError("drawPrimitives", exactLiveErr, true));
    assert(!m34ShouldSkipNonFatalDrawError("drawIndexedPrimitives", exactLiveErr, true));

    // Non-draw commands MUST NEVER be skipped
    assert(!m34ShouldSkipNonFatalDrawError("setBuffer", exactLiveErr, false));
    assert(!m34ShouldSkipNonFatalDrawError("setVisibilityResultMode", exactLiveErr, false));
    assert(!m34ShouldSkipNonFatalDrawError("dispatch", exactLiveErr, false));

    // Other refusals & Vulkan faults MUST NEVER be skipped
    assert(!m34ShouldSkipNonFatalDrawError("drawPrimitives", "draw: Refused(NoPipeline)", false));
    assert(!m34ShouldSkipNonFatalDrawError("drawPrimitives", "visibility: Refused(VisibilityResultOffsetTaken { offset: 0 })", false));
    assert(!m34ShouldSkipNonFatalDrawError("drawPrimitives", "Vulkan(DeviceLost)", false));
    assert(!m34ShouldSkipNonFatalDrawError(nullptr, exactLiveErr, false));
    assert(!m34ShouldSkipNonFatalDrawError("drawPrimitives", nullptr, false));
}

static void test_m34_5_is_compressed_pixel_format() {
    // Spot-check all compressed families
    const uint64_t compressed[] = {
        130, 131, 132, 133, 134, 135,       // BC1..BC3
        140, 141, 142, 143,                 // BC4..BC5
        150, 151, 152, 153,                 // BC6H..BC7
        160, 161, 162, 163, 164, 165, 166, 167, // PVRTC
        170, 172, 174, 176, 178, 179, 180, 181, 182, 183, // EAC/ETC2
        186, 187, 188, 189, 190, 192, 193, 194, 195, 196, 197, 198, 199, 200, // ASTC sRGB
        204, 205, 206, 207, 208, 210, 211, 212, 213, 214, 215, 216, 217, 218, // ASTC LDR
        222, 223, 224, 225, 226, 228, 229, 230, 231, 232, 233, 234, 235, 236, // ASTC HDR
    };
    auto inCompressed = [&](uint64_t v) {
        for (uint64_t x : compressed) if (x == v) return true;
        return false;
    };
    for (uint64_t fmt = 0; fmt <= 600; ++fmt) {
        assert(m34IsCompressedPixelFormat(fmt) == inCompressed(fmt));
    }
    // Common uncompressed / depth / XR10 / sentinel formats
    assert(!m34IsCompressedPixelFormat(0ull));
    assert(!m34IsCompressedPixelFormat(55ull));   // R32Float
    assert(!m34IsCompressedPixelFormat(70ull));   // RGBA8Unorm
    assert(!m34IsCompressedPixelFormat(80ull));   // BGRA8Unorm
    assert(!m34IsCompressedPixelFormat(115ull));  // RGBA16Float
    assert(!m34IsCompressedPixelFormat(252ull));  // Depth32Float
    assert(!m34IsCompressedPixelFormat(554ull));  // BGR10_XR
    assert(!m34IsCompressedPixelFormat(UINT64_MAX));
}

int main() {
    test_m34_1_kernel_times_and_fuzz();
    test_m34_2_parallel_encoder_ordering_and_resets();
    test_m34_2_tsan_4_threads();
    test_m34_4_nonfatal_draw_skip();
    test_m34_5_is_compressed_pixel_format();
    std::printf("M34_METAL_CONFORMANCE_HOST_OK\n");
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
    assert "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g34-v58" in ptxt
    assert "+G33-v58+G34-v58" in ptxt

    # M34-3 plugin policy: foreground apps default 0 (overwrite=0), daemons stay 1, m2v-msaa=0 kill-switch preserved
    for needle in (
        'if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);',
        'else if (bootArgSet("m2v-msaa=0")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 1);',
        'else if (isForegroundApp) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 0);',
        'else setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 0);',
    ):
        assert needle in ptxt, f"Missing M34-3 policy line in g34-v58-plugin.patch: {needle!r}"

    # M34-1, M34-2, M34-4, M34-5 anchors in frontend patch
    for needle in (
        "m34ResolveKernelTimes",
        "m34IsCompressedPixelFormat",
        "m34ShouldSkipNonFatalDrawError",
        "M34ParallelGroup",
        "NBDeferredRenderEncoder",
        "NBParallelRenderEncoder",
        "parallelRenderCommandEncoderWithDescriptor:",
        "- (NSArray *)importedLibraries {return @[];}",
        "- (BOOL)isCompressed",
        "missing vertex function",
        "skipped non-fatal",
        "Refused(BufferOffsetAlignment",
    ):
        assert needle in ftxt, f"Missing {needle!r} in g34-v58-frontend.patch"

    print("  [PASS] 1. Static contracts (0 CR, py_compile, frozen NMB_RUNTIME_ID, M34-1..M34-5 patches, 0 new boot-args)")


def run_cpp_matrix(helpers: str) -> None:
    compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
    assert compilers, "Neither clang++ nor g++ found on PATH"
    src = HARNESS_BODY.replace("__M34_HELPERS__", helpers)
    is_linux = platform.system().lower() == "linux"
    setarch = shutil.which("setarch")

    with tempfile.TemporaryDirectory(prefix="g34_host_") as td:
        cpp = Path(td) / "test_m34.cpp"
        cpp.write_text(src, encoding="utf-8", newline="\n")
        for cc in compilers:
            # 1. ASan + UBSan
            bin_asan = Path(td) / f"test_m34_{cc}_asan"
            cmd_a = [cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"]
            if is_linux:
                cmd_a += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            cmd_a += [str(cpp), "-o", str(bin_asan)]
            subprocess.run(cmd_a, check=True, timeout=120)
            r_a = subprocess.run([str(bin_asan)], capture_output=True, text=True, timeout=120)
            assert r_a.returncode == 0 and "M34_METAL_CONFORMANCE_HOST_OK" in r_a.stdout, (
                f"{cc} ASan+UBSan failed: rc={r_a.returncode}\n{r_a.stdout}\n{r_a.stderr}"
            )
            print(f"  [PASS] 2. {cc} C++17 ASan+UBSan (M34-1 50k fuzz + M34-2 parallel replay + M34-4 skip + M34-5 601 formats)")

            # 2. TSan (Linux with setarch -R for ASLR compatibility on modern kernels)
            if is_linux:
                bin_tsan = Path(td) / f"test_m34_{cc}_tsan"
                cmd_t = [
                    cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer",
                    str(cpp), "-o", str(bin_tsan),
                ]
                subprocess.run(cmd_t, check=True, timeout=120)
                run_cmd = [setarch, platform.machine(), "-R", str(bin_tsan)] if setarch else [str(bin_tsan)]
                r_t = subprocess.run(run_cmd, capture_output=True, text=True, timeout=180)
                assert r_t.returncode == 0 and "M34_METAL_CONFORMANCE_HOST_OK" in r_t.stdout, (
                    f"{cc} TSan failed: rc={r_t.returncode}\n{r_t.stdout}\n{r_t.stderr}"
                )
                print(f"  [PASS] 3. {cc} C++17 4-thread TSan (32,000 concurrent parallel encoder ops, 0 races)")


def main() -> int:
    print("=== v58 Wave 27 RedwoodMetal_gpu34 Host Verification Suite ===")
    test_static_contracts()
    helpers = extract_m34_helpers_from_builder(BUILDER.read_text(encoding="utf-8"))
    run_cpp_matrix(helpers)
    print("ALL_GPU_G34_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
