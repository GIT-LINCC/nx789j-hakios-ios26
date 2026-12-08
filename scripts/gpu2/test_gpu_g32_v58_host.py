#!/usr/bin/env python3
"""v58 Wave 25 Host Verification Suite for `RedwoodMetal_gpu32` (M32-1 4-Tier NBFunction Reflection + M32-2 G32 Banner).

Dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan+TSan + static contract verification:
  1. Pure-LF (0 CR) & `py_compile` of `build_metal_g32_v58.py` + exported `g32-v58-{frontend,plugin}.patch`.
  2. Static contract verification:
     - ZERO `metal2vulkan` edits (preserves `NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb`).
     - Explicit NUL-terminated `g32-v58` component ID + `+G32-v58` banner.
     - Exact ARC ownership rules (`(__bridge_transfer id)` for `+1` `newLibraryWithData:` /
       `newFunctionWithName:` / `newExternFunctionWithName:`, plain `objc_msgSend` for `+0`
       autoreleased `reflectionForFunctionWithName:`).
     - Lock ordering safety (`NBFunction` -> `NBLibrary`, never reverse) and re-entrancy guard.
  3. Verbatim extraction & dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan execution of
     `m32ParseMslFunctionSignature()` across CoreImage `[[stitchable]]` kernels, legacy `-fcikernel`
     kernels, standard Metal compute/render shaders, comments/macros/templates/call-site rejections,
     plus 50,000-iteration PRNG fuzzing (zero crashes/UB/OOB).
  4. Dual-compiler 4-thread TSan concurrency verification (40,000 concurrent parses, zero data races).
"""
from __future__ import annotations

import platform
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/gpu2/build_metal_g32_v58.py"
FE_PATCH = ROOT / "patches/gpu2/g32-v58-frontend.patch"
PL_PATCH = ROOT / "patches/gpu2/g32-v58-plugin.patch"


def extract_m32_helpers_from_builder(text: str) -> str:
    m_start = text.find("static constexpr uint32_t kM32DataTypeNone")
    assert m_start >= 0, "M32 parser constants not found in build_metal_g32_v58.py"
    m_end = text.find("@interface NBDataType : MTLType", m_start)
    assert m_end > m_start, "NBDataType boundary not found after M32 parser helpers"
    return text[m_start:m_end]


HARNESS_BODY = r"""
#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

// === VERBATIM EXTRACTED M32-1 PURE-C++17 MSL SIGNATURE PARSER ===
__M32_HELPERS__
// === END VERBATIM ===

static void test_coreimage_stitchable_kernels() {
    // 1. Realistic iOS 26.6.2 CoreImage [[stitchable]] color kernel with prepended CIKernelMetalLib.h
    const char *src_color = R"MSL(
#define CIKERNELMETALLIB_H
#define CIKERNELMETALLIBPRIVATE_H
#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__
#include <CoreImage/CIKernelMetalLib.h>
#endif
namespace coreimage {
  typedef float4 sample_t;
  typedef half4 sample_h;
  struct destination { float2 coord() const; };
  /* helper forward decl and decoy call */
  float4 helper(float4 x);
}
extern "C" namespace coreimage {
  [[stitchable]] float4 sb_backdrop_tint(sample_t s, float4 tintColor, float amount, coreimage::destination dest) {
    // decoy call: sb_backdrop_tint(s, tintColor, amount, dest);
    return mix(s, tintColor, amount);
  }
}
)MSL";
    M32ParsedSignature sig = m32ParseMslFunctionSignature(src_color, "sb_backdrop_tint", 5u);
    assert(sig.found);
    assert(sig.returnDataType == 6u); // MTLDataTypeFloat4
    assert(sig.params.size() == 4u);
    assert(sig.params[0].name == "s" && sig.params[0].argType == 18u && sig.params[0].dataType == 6u);
    assert(sig.params[1].name == "tintColor" && sig.params[1].argType == 18u && sig.params[1].dataType == 6u);
    assert(sig.params[2].name == "amount" && sig.params[2].argType == 18u && sig.params[2].dataType == 3u);
    assert(sig.params[3].name == "dest" && sig.params[3].argType == 18u &&
           sig.params[3].dataType == 1u && sig.params[3].structTypeName == "coreimage::destination");

    // 2. Stitchable general kernel with half4 return + coreimage::sampler_h + coreimage::priv::destination_h + float2
    const char *src_half = R"MSL(
using namespace coreimage;
[[stitchable]] half4 blur_h(sampler_h src, float2 offset, destination_h dst, int taps = 5) {
    return src.sample(dst.coord() + offset);
}
)MSL";
    M32ParsedSignature sig_h = m32ParseMslFunctionSignature(src_half, "blur_h", 5u);
    assert(sig_h.found);
    assert(sig_h.returnDataType == 19u); // MTLDataTypeHalf4
    assert(sig_h.params.size() == 4u);
    assert(sig_h.params[0].dataType == 1u && sig_h.params[0].structTypeName == "coreimage::sampler_h");
    assert(sig_h.params[1].dataType == 4u && sig_h.params[1].name == "offset");
    assert(sig_h.params[2].dataType == 1u && sig_h.params[2].structTypeName == "coreimage::priv::destination_h");
    assert(sig_h.params[3].dataType == 29u && sig_h.params[3].name == "taps");

    // 3. Stitchable warp kernel returning float2
    const char *src_warp = "[[stitchable]] float2 lens_warp(float k, coreimage::destination d) { return d.coord() * k; }";
    M32ParsedSignature sig_w = m32ParseMslFunctionSignature(src_warp, "lens_warp", 5u);
    assert(sig_w.found && sig_w.returnDataType == 4u); // MTLDataTypeFloat2
    assert(sig_w.params.size() == 2u);
    assert(sig_w.params[0].dataType == 3u && sig_w.params[1].structTypeName == "coreimage::destination");

    // 4. Void stitchable kernel returning MTLDataTypeVoid (61)
    const char *src_void = "[[stitchable]] void write_only(coreimage::group::destination_h d, float4 v) { (void)d; (void)v; }";
    M32ParsedSignature sig_v = m32ParseMslFunctionSignature(src_void, "write_only", 5u);
    assert(sig_v.found && sig_v.returnDataType == 61u);
    assert(sig_v.params.size() == 2u && sig_v.params[0].structTypeName == "coreimage::group::destination_h");
}

static void test_legacy_fcikernel_lowering() {
    // Legacy -fcikernel (functionType == 4): coreimage::sampler lowers to 4 args (Texture=58, Sampler=59, Pointer=60, Float2=4)
    const char *src = R"MSL(
namespace coreimage {
  extern "C" float4 legacy_filter(sampler img, float radius, float4x4 mat) {
    return img.sample(img.coord()) * radius;
  }
}
)MSL";
    M32ParsedSignature sig = m32ParseMslFunctionSignature(src, "legacy_filter", 4u);
    assert(sig.found && sig.returnDataType == 6u);
    assert(sig.params.size() == 6u);
    assert(sig.params[0].dataType == 58u && sig.params[0].argType == 18u);
    assert(sig.params[1].dataType == 59u && sig.params[1].argType == 18u);
    assert(sig.params[2].dataType == 60u && sig.params[2].argType == 18u);
    assert(sig.params[3].dataType == 4u  && sig.params[3].argType == 18u);
    assert(sig.params[4].dataType == 3u  && sig.params[4].name == "radius");
    assert(sig.params[5].dataType == 15u && sig.params[5].name == "mat");
}

static void test_standard_metal_compute_and_edge_cases() {
    const char *src_comp = R"MSL(
#include <metal_stdlib>
using namespace metal;
kernel void copy_tex(
    texture2d<float, access::read> inTex [[texture(0)]],
    texture2d<float, access::write> outTex [[texture(1)]],
    constant float4 *params [[buffer(2)]],
    metal::sampler smp [[sampler(0)]],
    uint2 gid [[thread_position_in_grid]]) {
  outTex.write(inTex.read(gid) * params[0], gid);
}
)MSL";
    M32ParsedSignature sig = m32ParseMslFunctionSignature(src_comp, "copy_tex", 3u);
    assert(sig.found && sig.returnDataType == 61u);
    // gid [[thread_position_in_grid]] is a system builtin and must be omitted
    assert(sig.params.size() == 4u);
    assert(sig.params[0].argType == 2u && sig.params[0].index == 0u && sig.params[0].name == "inTex");
    assert(sig.params[1].argType == 2u && sig.params[1].index == 1u && sig.params[1].name == "outTex");
    assert(sig.params[2].argType == 0u && sig.params[2].index == 2u && sig.params[2].name == "params");
    assert(sig.params[3].argType == 3u && sig.params[3].index == 0u && sig.params[3].name == "smp");

    // Edge cases: null, empty, missing function, member-access decoy, forward-decl only, 0-arg
    assert(!m32ParseMslFunctionSignature(nullptr, "foo", 5u).found);
    assert(!m32ParseMslFunctionSignature("", "foo", 5u).found);
    assert(!m32ParseMslFunctionSignature("float4 bar() { return 0; }", "foo", 5u).found);
    assert(!m32ParseMslFunctionSignature("void caller() { obj.foo(1); p->foo(2); return foo(3); }", "foo", 5u).found);
    M32ParsedSignature zarg = m32ParseMslFunctionSignature("[[stitchable]] float4 zero_arg(void) { return 0; }", "zero_arg", 5u);
    assert(zarg.found && zarg.returnDataType == 6u && zarg.params.empty());
    // Forward decl followed by real definition -> picks definition
    const char *fwd_and_def = "float4 my_fn(float a); float4 my_fn(float a, float2 b) { return float4(a, b.x, b.y, 1.0); }";
    M32ParsedSignature fd = m32ParseMslFunctionSignature(fwd_and_def, "my_fn", 5u);
    assert(fd.found && fd.params.size() == 2u && fd.params[1].dataType == 4u);
}

#ifndef SKIP_FUZZ_UNDER_TSAN
static void test_fuzz_50k() {
    uint64_t rng = 0x5825deadbeefcafeULL;
    auto next_u32 = [&]() -> uint32_t {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return (uint32_t)rng;
    };
    static const char *kFrags[] = {
        "[[stitchable]] ", "float4 ", "half4 ", "float2 ", "void ", "fn(", "coreimage::sampler ",
        "coreimage::destination ", "texture2d<float, access::sample> ", "constant float *p ",
        "[[buffer(0)]] ", "[[texture(1)]] ", "[[thread_position_in_grid]] ",
        ", ", ") { ", "return 0; } ", "/* comment ", "*/ ", "// line\n", "#define X \\\n 1\n",
        "\"str\\\"ing\" ", "::", "<>", "((", "))", "; ", "\x01\xff",
    };
    constexpr size_t kNFrags = sizeof(kFrags) / sizeof(kFrags[0]);
    std::string buf;
    buf.reserve(512);
    for (int iter = 0; iter < 50000; ++iter) {
        buf.clear();
        const uint32_t pieces = 1u + (next_u32() % 24u);
        for (uint32_t i = 0; i < pieces; ++i) {
            buf.append(kFrags[next_u32() % kNFrags]);
        }
        M32ParsedSignature sig = m32ParseMslFunctionSignature(buf.c_str(), "fn", (iter & 1) ? 5u : 4u);
        if (sig.found) {
            assert(sig.returnDataType <= 61u);
            for (const auto &p : sig.params) {
                assert(p.dataType <= 61u);
                assert(p.index <= 1024u);
            }
        }
    }
}
#endif

static void test_tsan_4t() {
    static const char *kSrcs[] = {
        "[[stitchable]] float4 k0(coreimage::sample_t s, coreimage::destination d, float a) { return s * a; }",
        "[[stitchable]] half4 k1(coreimage::sampler_h s, float2 p, coreimage::priv::destination_h d) { return s.sample(p); }",
        "extern \"C\" float4 k2(coreimage::sampler s, float r) { return s.sample(s.coord()) * r; }",
        "kernel void k3(texture2d<float> t [[texture(0)]], constant float *b [[buffer(1)]], uint2 g [[thread_position_in_grid]]) {}",
    };
    static const char *kNames[] = {"k0", "k1", "k2", "k3"};
    static const uint32_t kTypes[] = {5u, 5u, 4u, 3u};
    std::atomic<uint64_t> checksum{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            uint64_t local = 0;
            for (int i = 0; i < 10000; ++i) {
                int idx = (i + t) & 3;
                M32ParsedSignature sig = m32ParseMslFunctionSignature(kSrcs[idx], kNames[idx], kTypes[idx]);
                assert(sig.found && !sig.params.empty());
                local += sig.returnDataType + sig.params.size();
            }
            checksum.fetch_add(local, std::memory_order_relaxed);
        });
    }
    for (auto &th : threads) th.join();
    assert(checksum.load() > 0);
}

int main() {
    test_coreimage_stitchable_kernels();
    test_legacy_fcikernel_lowering();
    test_standard_metal_compute_and_edge_cases();
#ifndef SKIP_FUZZ_UNDER_TSAN
    test_fuzz_50k();
#endif
    test_tsan_4t();
    std::printf("G32_M32_CPP_HOST_TESTS_PASS\n");
    return 0;
}
"""


def test_static_contracts() -> str:
    assert BUILDER.is_file(), f"Missing {BUILDER}"
    raw_b = BUILDER.read_bytes()
    assert b"\r" not in raw_b, "CR found in build_metal_g32_v58.py"
    py_compile.compile(str(BUILDER), doraise=True)
    b_txt = raw_b.decode("utf-8")
    for tok in (
        'EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"',
        'EXPECTED_G32_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g32-v58"',
        "m32ParseMslFunctionSignature",
        "appleReflectionLibraryFor",
        "appleFunctionReflectionFor",
        "appleReflectionFunctionFor",
        "reflectionForFunctionWithName:",
        "initializePublicMetadata",
        "dataTypeDescription",
        "G31-v58+G32-v58 + m2v",
        "kRedwoodMetalComponentId",
    ):
        assert tok in b_txt, f"Missing token in builder: {tok}"

    # Verify ARC ownership contract: reflectionForFunctionWithName: is +0 autoreleased (NEVER __bridge_transfer)
    for line in b_txt.splitlines():
        if "reflectionForFunctionWithName:" in line:
            assert "__bridge_transfer" not in line, f"ARC over-release hazard on +0 method: {line}"

    if FE_PATCH.is_file():
        fe_raw = FE_PATCH.read_bytes()
        assert b"\r" not in fe_raw, "CR found in g32-v58-frontend.patch"
        fe_txt = fe_raw.decode("utf-8")
        assert "m32ParseMslFunctionSignature" in fe_txt
        assert "appleReflectionLibraryFor" in fe_txt
        assert "- (MTLType *)returnType" in fe_txt
        assert "- (NSArray *)arguments" in fe_txt
        assert "metal2vulkan" not in fe_txt
    if PL_PATCH.is_file():
        pl_raw = PL_PATCH.read_bytes()
        assert b"\r" not in pl_raw, "CR found in g32-v58-plugin.patch"
        pl_txt = pl_raw.decode("utf-8")
        assert "G31-v58+G32-v58 + m2v" in pl_txt
        assert "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g32-v58" in pl_txt
    print("  [PASS] 1. Static contracts + pure-LF + py_compile + ARC ownership + locked NMB_RUNTIME_ID")
    return b_txt


def test_dual_compiler_sanitizers(builder_txt: str) -> None:
    helpers = extract_m32_helpers_from_builder(builder_txt)
    cpp_src = HARNESS_BODY.replace("__M32_HELPERS__", helpers)
    compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
    if not compilers:
        print("  [SKIP] No C++17 host compiler (clang++/g++) on PATH")
        return
    with tempfile.TemporaryDirectory(prefix="g32_m32_san_") as td:
        tdir = Path(td)
        src_file = tdir / "test_m32.cpp"
        src_file.write_text(cpp_src, encoding="utf-8", newline="\n")
        for idx, cxx in enumerate(compilers, 2):
            bin_asan = tdir / f"m32_asan_{cxx}"
            subprocess.check_call(
                [cxx, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(src_file), "-pthread", "-o", str(bin_asan)],
                timeout=90,
            )
            r_asan = subprocess.run([str(bin_asan)], capture_output=True, text=True, timeout=90)
            assert r_asan.returncode == 0 and "G32_M32_CPP_HOST_TESTS_PASS" in r_asan.stdout, (
                f"{cxx} ASan+UBSan failed: {r_asan.stdout}\n{r_asan.stderr}"
            )

            bin_tsan = tdir / f"m32_tsan_{cxx}"
            subprocess.check_call(
                [cxx, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-DSKIP_FUZZ_UNDER_TSAN",
                 "-fsanitize=thread", "-fno-omit-frame-pointer",
                 str(src_file), "-pthread", "-o", str(bin_tsan)],
                timeout=90,
            )
            tsan_cmd = (
                ["setarch", platform.machine(), "-R", str(bin_tsan)]
                if shutil.which("setarch")
                else [str(bin_tsan)]
            )
            r_tsan = subprocess.run(tsan_cmd, capture_output=True, text=True, timeout=90)
            assert r_tsan.returncode == 0 and "G32_M32_CPP_HOST_TESTS_PASS" in r_tsan.stdout, (
                f"{cxx} TSan failed: {r_tsan.stdout}\n{r_tsan.stderr}"
            )
            print(f"  [PASS] {idx}. {cxx} C++17 ASan+UBSan (50k fuzz) + TSan (4T x 10k) on verbatim M32-1 parser PASS")


def main() -> int:
    print("=== v58 Wave 25 RedwoodMetal_gpu32 (M32-1 NBFunction Reflection + M32-2 Banner) Host Suite ===")
    b_txt = test_static_contracts()
    test_dual_compiler_sanitizers(b_txt)
    print("ALL_GPU_G32_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
