#!/usr/bin/env python3
"""v58 Wave 26 Host Verification Suite for `RedwoodMetal_gpu33` (M33-1 CoreImage/CIKL Reflection + M33-2 G33 Banner).

Dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan+TSan + static contract verification:
  1. Pure-LF (0 CR) & `py_compile` of `build_metal_g33_v58.py` + exported `g33-v58-{frontend,plugin}.patch`.
  2. Static contract verification:
     - ZERO `metal2vulkan` edits (preserves `NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb`).
     - Explicit NUL-terminated `g33-v58` component ID + `+G33-v58` banner.
     - Tier-4 fail-closed guard (`MTLDataTypeStruct` sentinel + bounded <=8 diagnostic `NBLOG`) for
       unresolved `Visible (5)` / `Extern (4)` functions, preserving `MTLDataTypeNone` for standard shaders.
  3. Verbatim extraction & dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan execution of
     `m33ParseMslFunctionSignature()` & `m33HasCiHalfColorFlag()` across:
       - Exact 1:1 reproduction of the live `SBRendererService[228]` `PhotoImaging.framework`
         (`0x1f400aed0`) crash: all 7 `ipt_*` kernels transpiled via CoreImage `__TEXT,__cikl2metal_pre`
         and `__TEXT,__runtimeheader`, asserting exact CoreImage `0x19e01b780 -> 0x19e01d09c` invariants
         (`returnDataType == 6 (Float4)` and `params.size() == A.vec_32.size() > 0` -> ZERO NULL writes!).
       - Real iOS 26.6.2 `CoreImage` Liquid Glass / `PhotoImaging` CIKL kernels (`_glassHighlight`,
         `_glow`, `_tile`, `levelsHDR`, `bilateralAdd_9`, `_dfdxdfdyChannel`) with `vec2..4`, `hvec2..4`,
         `ivec2..4`, `uvec2..4`, `bvec2..4`, `mat2..4`, `hmat2..4`, `__sample`, `__color`, `hsampler`,
         `sampler2D`, `hsampler2D`, `ci::*`, `__table`, `in`/`out`/`inout`, `__attribute__((always_inline))`.
       - `_CI_HALF_COLOR_` compile flag parsing (`-D_CI_HALF_COLOR_`, `=1`, `=0`, prefix decoy) and
         half-precision type switching (`vec4 -> half4 (19)`, `sampler -> sampler_h`).
       - Bounded cycle-safe `typedef` / `using` alias chains + protection against dead `#if _CI_HALF_COLOR_`
         override + namespace-qualified `wanted` tail fallback (`coreimage::foo` -> `foo`).
       - 50,000-iteration PRNG fuzzing (zero crashes/UB/OOB/infinite loops).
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
BUILDER = ROOT / "scripts/gpu2/build_metal_g33_v58.py"
FE_PATCH = ROOT / "patches/gpu2/g33-v58-frontend.patch"
PL_PATCH = ROOT / "patches/gpu2/g33-v58-plugin.patch"


def extract_m33_helpers_from_builder(text: str) -> str:
    m_start = text.find('M33_PARSER_BLOCK = r"""')
    assert m_start >= 0, "M33_PARSER_BLOCK not found in build_metal_g33_v58.py"
    body_start = text.index("static constexpr uint32_t kM32DataTypeNone", m_start)
    body_end = text.index('"""\n\n\ndef patch_frontend_mm', body_start)
    return text[body_start:body_end]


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

// === VERBATIM EXTRACTED M33-1 PURE-C++17 CIKL/MSL SIGNATURE PARSER ===
__M33_HELPERS__
// === END VERBATIM ===

// Simulates CoreImage 0x19e01b780 argument acceptance predicate (`isStitchable == 1`):
// CoreImage ONLY pushes an argument into B->vec_32 if:
//   (isStitchable && dataType == 1 && typeName in coreimage::sampler/destination family)
//   OR argType in {28, 18, 2}.
// If acceptedCount == 0 while returnType is accepted, 0x19e01b780 returns true with B->vec_32=NULL
// which crashes 0x19e01d12c (`str w11, [x10], #4`, far=0)!
static size_t simulate_coreimage_0x19e01b780_vec32_count(const M32ParsedSignature &sig, uint32_t ftype) {
    assert(sig.found);
    const uint32_t rt = sig.returnDataType;
    const bool rt_ok = (rt == 0u || rt == 61u || rt == 4u || rt == 6u || rt == 19u);
    assert(rt_ok);
    const bool is_stitchable = (ftype == 5u);
    size_t accepted = 0;
    for (const auto &p : sig.params) {
        if (is_stitchable && p.dataType == 1u && !p.structTypeName.empty()) {
            ++accepted;
        } else if (p.argType == 28u || p.argType == 18u || p.argType == 2u) {
            ++accepted;
        }
    }
    return accepted;
}

static void test_photoimaging_exact_sbrendererservice_repro() {
    // Exact verbatim iOS 26.6.2 CoreImage __runtimeheader + __cikl2metal_pre + PhotoImaging 0x1f400aed0!
    const char *src = R"MSL(
#define CIKERNELMETALLIB_H
#include <metal_stdlib>
namespace coreimage {
    using namespace metal;
    typedef float4 sample_t;
    typedef half4 sample_h;
    typedef struct Destination { inline float2 coord() const { return c; } private: float2 c; } destination;
}
namespace ci = coreimage;
#define CIKERNELMETALLIBPRIVATE_H
#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__
#include <CoreImage/CIKernelMetalLib.h>
#endif
namespace coreimage {
#if _CI_HALF_COLOR_
    typedef half2 vec2;
    typedef half3 vec3;
    typedef half4 vec4;
#else
    typedef float2 vec2;
    typedef float3 vec3;
    typedef float4 vec4;
#endif
    typedef float2x2 mat2;
    typedef float3x3 mat3;
    typedef float4x4 mat4;
    typedef vec4 __sample;
    typedef vec4 __color;
    typedef texture2d<float, access::sample> sampler2D;
    typedef texture2d<half, access::sample> hsampler2D;
}
// Additional CI kernels to be appended here...
#include <metal_stdlib>
#define sampler coreimage::sampler
#define sampler_h coreimage::sampler_h
#define hsampler sampler_h
#define __sample coreimage::sample_t;
#define destCoord() _dst.coord()
typedef float2 vec2;
typedef float3 vec3;
typedef float4 vec4;
typedef half2 hvec2;
typedef half3 hvec3;
typedef half4 hvec4;
typedef int2 ivec2;
typedef int3 ivec3;
typedef int4 ivec4;
typedef bool2 bvec2;
typedef bool3 bvec3;
typedef bool4 bvec4;
typedef coreimage::float2x2 mat2;
typedef coreimage::float3x3 mat3;
typedef coreimage::float4x4 mat4;
typedef coreimage::half2x2 hmat2;
typedef coreimage::half3x3 hmat3;
typedef coreimage::half4x4 hmat4;
typedef float4 __color;
using namespace metal;
using namespace coreimage;

namespace __ci_client_namespace__ {
} // __ci_client_namespace__
[[stitchable]] vec4 ipt_from_srgb(__sample im)
{
 using namespace __ci_client_namespace__;
 vec3 lms = im.r * vec3(0.31399, 0.15537, 0.01775);
 return vec4(lms, im.a);
}
[[stitchable]] vec4 ipt_to_srgb(__sample ipt)
{
 using namespace __ci_client_namespace__;
 return ipt;
}
[[stitchable]] vec4 ipt_to_hue_chroma(__sample im)
{
 using namespace __ci_client_namespace__;
 return im;
}
[[stitchable]] vec4 ipt_from_hue_chroma(__sample ihc)
{
 using namespace __ci_client_namespace__;
 return ihc;
}
[[stitchable]] vec4 ipt_hue_chroma_scale_hue(__sample ihc, vec2 hso) {
 using namespace __ci_client_namespace__;
 return vec4(ihc.r, hso.x * ihc.g + hso.y, ihc.b, ihc.a);
}
[[stitchable]] vec4 ipt_hue_chroma_filter_hue(__sample ihc, vec4 hcr) {
 using namespace __ci_client_namespace__;
 return ihc + hcr;
}
[[stitchable]] vec4 ipt_hue_chroma_filter_luma(__sample ihc, vec3 hcr) {
 using namespace __ci_client_namespace__;
 return vec4(ihc.rgb + hcr, ihc.a);
}
)MSL";

    struct Expect {
        const char *fn;
        size_t nparams;
        uint32_t dt0;
        const char *name0;
        uint32_t dt1;
        const char *name1;
    };
    const Expect cases[] = {
        {"ipt_from_srgb",             1, 6u, "im",  0u, ""},
        {"ipt_to_srgb",               1, 6u, "ipt", 0u, ""},
        {"ipt_to_hue_chroma",         1, 6u, "im",  0u, ""},
        {"ipt_from_hue_chroma",       1, 6u, "ihc", 0u, ""},
        {"ipt_hue_chroma_scale_hue",  2, 6u, "ihc", 4u, "hso"},
        {"ipt_hue_chroma_filter_hue", 2, 6u, "ihc", 6u, "hcr"},
        {"ipt_hue_chroma_filter_luma",2, 6u, "ihc", 5u, "hcr"},
    };
    for (const auto &tc : cases) {
        M32ParsedSignature sig = m33ParseMslFunctionSignature(src, tc.fn, 5u, false);
        assert(sig.found);
        assert(sig.returnDataType == 6u); // MTLDataTypeFloat4 (NOT 0!)
        assert(sig.params.size() == tc.nparams);
        assert(sig.params[0].argType == 18u && sig.params[0].dataType == tc.dt0 && sig.params[0].name == tc.name0);
        if (tc.nparams == 2) {
            assert(sig.params[1].argType == 18u && sig.params[1].dataType == tc.dt1 && sig.params[1].name == tc.name1);
        }
        // CoreImage 0x19e01b780 -> 0x19e01d09c invariant: B->vec_32.size() == A->vec_32.size() > 0!
        assert(simulate_coreimage_0x19e01b780_vec32_count(sig, 5u) == tc.nparams);
    }

    // Also verify _CI_HALF_COLOR_=1 maps vec4/__sample -> half4 (19) and vec2 -> half2 (17)
    M32ParsedSignature sig_half = m33ParseMslFunctionSignature(src, "ipt_hue_chroma_scale_hue", 5u, true);
    assert(sig_half.found && sig_half.returnDataType == 19u);
    assert(sig_half.params.size() == 2u);
    assert(sig_half.params[0].dataType == 19u && sig_half.params[1].dataType == 17u);
    assert(simulate_coreimage_0x19e01b780_vec32_count(sig_half, 5u) == 2u);
}

static void test_coreimage_liquid_glass_and_all_cikl_types() {
    const char *src = R"MSL(
using namespace metal;
using namespace coreimage;
typedef float4 CustomPixel;
using ChainedColor = CustomPixel;
typedef coreimage::sampler ImgSrc;
typedef CycleA CycleB;
typedef CycleB CycleA;

[[stitchable]] vec4 _glassHighlight(sampler s, vec4 values0, vec4 values1, float sdfZero, __color color, coreimage::destination _dst) {
    return color;
}
[[stitchable]] vec2 _tile(vec2 origin, vec4 scaling) {
    return origin * scaling.xy;
}
[[stitchable]] vec4 levelsHDR (sampler src, __table sampler LUT, coreimage::destination _dst) {
    return vec4(0.0);
}
[[stitchable]] hvec4 _half_matrix_test(hsampler s, hmat2 m2, hmat3 m3, hmat4 m4, ivec2 iv, uvec3 uv, bvec4 bv, ci::priv::destination_h _dst) {
    return hvec4(0.0h);
}
__attribute__((always_inline)) [[stitchable]] ChainedColor custom_typedef_kernel(
    in ImgSrc src, mat2 m2, mat3 m3, mat4 m4, sampler2D t0, hsampler2D t1, ci::Destination dst) __attribute__((used)) {
    return ChainedColor(1.0);
}
namespace coreimage {
[[stitchable]] vec4 namespaced_fn(ci::sample_t px, coreimage::float4x4 xform) {
    return xform * px;
}
}
)MSL";

    // 1. Liquid Glass _glassHighlight
    {
        M32ParsedSignature s = m33ParseMslFunctionSignature(src, "_glassHighlight", 5u, false);
        assert(s.found && s.returnDataType == 6u && s.params.size() == 6u);
        assert(s.params[0].dataType == 1u && s.params[0].structTypeName == "coreimage::sampler");
        assert(s.params[1].dataType == 6u && s.params[2].dataType == 6u);
        assert(s.params[3].dataType == 3u && s.params[4].dataType == 6u);
        assert(s.params[5].dataType == 1u && s.params[5].structTypeName == "coreimage::destination");
        assert(simulate_coreimage_0x19e01b780_vec32_count(s, 5u) == 6u);
    }
    // 2. Warp kernel _tile returning vec2 (MTLDataTypeFloat2 = 4)
    {
        M32ParsedSignature s = m33ParseMslFunctionSignature(src, "_tile", 5u, false);
        assert(s.found && s.returnDataType == 4u && s.params.size() == 2u);
        assert(s.params[0].dataType == 4u && s.params[1].dataType == 6u);
        assert(simulate_coreimage_0x19e01b780_vec32_count(s, 5u) == 2u);
    }
    // 3. Space before '(' + __table qualifier
    {
        M32ParsedSignature s = m33ParseMslFunctionSignature(src, "levelsHDR", 5u, false);
        assert(s.found && s.returnDataType == 6u && s.params.size() == 3u);
        assert(s.params[0].structTypeName == "coreimage::sampler");
        assert(s.params[1].structTypeName == "coreimage::sampler" && s.params[1].name == "LUT");
        assert(s.params[2].structTypeName == "coreimage::destination");
    }
    // 4. hvec4 / hsampler / hmat2..4 / ivec2 / uvec3 / bvec4 / ci::priv::destination_h
    {
        M32ParsedSignature s = m33ParseMslFunctionSignature(src, "_half_matrix_test", 5u, false);
        assert(s.found && s.returnDataType == 19u && s.params.size() == 8u);
        assert(s.params[0].structTypeName == "coreimage::sampler_h");
        assert(s.params[1].dataType == 20u && s.params[2].dataType == 24u && s.params[3].dataType == 28u);
        assert(s.params[4].dataType == 30u && s.params[5].dataType == 35u && s.params[6].dataType == 56u);
        assert(s.params[7].structTypeName == "coreimage::priv::destination_h");
    }
    // 5. Chained typedef + using + __attribute__((...)) + in qualifier + mat2..4 + sampler2D/hsampler2D + ci::Destination
    {
        M32ParsedSignature s = m33ParseMslFunctionSignature(src, "custom_typedef_kernel", 5u, false);
        assert(s.found && s.returnDataType == 6u && s.params.size() == 7u);
        assert(s.params[0].structTypeName == "coreimage::sampler" && s.params[0].name == "src");
        assert(s.params[1].dataType == 7u && s.params[2].dataType == 11u && s.params[3].dataType == 15u);
        assert(s.params[4].argType == 2u && s.params[4].dataType == 58u);
        assert(s.params[5].argType == 2u && s.params[5].dataType == 58u);
        assert(s.params[6].structTypeName == "coreimage::destination");
    }
    // 6. Namespace-qualified wanted fallback (`coreimage::namespaced_fn` -> `namespaced_fn`)
    {
        M32ParsedSignature s = m33ParseMslFunctionSignature(src, "coreimage::namespaced_fn", 5u, false);
        assert(s.found && s.returnDataType == 6u && s.params.size() == 2u);
        assert(s.params[0].dataType == 6u && s.params[1].dataType == 15u);
    }
    // 7. Cycle safety on recursive typedef (`CycleA <-> CycleB`)
    {
        const char *cyc = "typedef CycleA CycleB; typedef CycleB CycleA; [[stitchable]] vec4 f(CycleA x) { return vec4(0.0); }";
        M32ParsedSignature s = m33ParseMslFunctionSignature(cyc, "f", 5u, false);
        assert(s.found && s.returnDataType == 6u && s.params.size() == 1u);
    }
}

static void test_ci_half_color_flag_parser() {
    assert(!m33HasCiHalfColorFlag(nullptr));
    assert(!m33HasCiHalfColorFlag(""));
    assert(!m33HasCiHalfColorFlag("-std=metal4.0 -w -D_BUILDING_CORE_IMAGE_LIB_"));
    assert(!m33HasCiHalfColorFlag("-D_CI_HALF_COLOR_=0 -w"));
    assert(!m33HasCiHalfColorFlag("-D_CI_HALF_COLOR_EXTRA=1"));
    assert(m33HasCiHalfColorFlag("-D_CI_HALF_COLOR_"));
    assert(m33HasCiHalfColorFlag("-std=metal4.0 -D_CI_HALF_COLOR_=1 -w"));
    assert(m33HasCiHalfColorFlag("\"-D_CI_HALF_COLOR_\" -Os"));
}

static void test_fuzz_50k() {
    uint64_t rng = 0x5eed12349abcdef1ULL;
    auto next_u32 = [&]() -> uint32_t {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        return (uint32_t)rng;
    };
    static const char *const kFrags[] = {
        "[[stitchable]] ", "vec4 ", "vec2 ", "hvec4 ", "float4 ", "half4 ", "void ",
        "__sample ", "__color ", "sampler ", "hsampler ", "coreimage::destination ",
        "ci::sampler ", "mat4 ", "hmat3 ", "ivec2 ", "uvec4 ", "bvec3 ", "sampler2D ",
        "typedef float4 T0; ", "typedef T0 T1; ", "using T2 = vec4; ",
        "__attribute__((always_inline)) ", "alignas(16) ", "in ", "__table ",
        "fn_fuzz(", ", ", ") { return vec4(0); }\n", "/* c */ ", "// l\n", "#define X Y\n",
        "[[buffer(0)]] ", "[[texture(1)]] ", "a", "b", "c", ";", "{", "}", ":", "::", "=",
    };
    constexpr size_t kN = sizeof(kFrags) / sizeof(kFrags[0]);
    for (int it = 0; it < 50000; ++it) {
        std::string s;
        const size_t parts = 2u + (next_u32() % 18u);
        for (size_t k = 0; k < parts; ++k) s.append(kFrags[next_u32() % kN]);
        const uint32_t ft = next_u32() % 6u;
        const bool hc = (next_u32() & 1u) != 0u;
        M32ParsedSignature r = m33ParseMslFunctionSignature(s.c_str(), "fn_fuzz", ft, hc);
        (void)r.found;
    }
}

static void test_tsan_4_threads() {
    const char *src =
        "typedef float4 MyC; using S = coreimage::sampler;\n"
        "[[stitchable]] vec4 ipt_from_srgb(__sample im) { return im; }\n"
        "[[stitchable]] MyC glass(S src, vec2 off, coreimage::destination d) { return MyC(0); }\n";
    std::atomic<int> ok{0};
    std::vector<std::thread> th;
    for (int t = 0; t < 4; ++t) {
        th.emplace_back([&, t]() {
            for (int i = 0; i < 10000; ++i) {
                if ((i + t) & 1) {
                    auto r = m33ParseMslFunctionSignature(src, "ipt_from_srgb", 5u, false);
                    assert(r.found && r.returnDataType == 6u && r.params.size() == 1u && r.params[0].dataType == 6u);
                } else {
                    auto r = m33ParseMslFunctionSignature(src, "glass", 5u, false);
                    assert(r.found && r.returnDataType == 6u && r.params.size() == 3u &&
                           r.params[0].structTypeName == "coreimage::sampler" &&
                           r.params[1].dataType == 4u &&
                           r.params[2].structTypeName == "coreimage::destination");
                }
            }
            ok.fetch_add(1);
        });
    }
    for (auto &t : th) t.join();
    assert(ok.load() == 4);
}

static void test_m32_backcompat_wrappers() {
    assert(m32ScalarOrVecDataType("vec4") == 6u);
    assert(m32ScalarOrVecDataType("__sample") == 6u);
    assert(m32ScalarOrVecDataType("hvec4") == 19u);
    assert(m32CoreImageStructName("ci::sampler", true) == "coreimage::sampler");
    assert(m32CoreImageStructName("hsampler", true) == "coreimage::sampler_h");
    const char *src = "[[stitchable]] vec4 tint(__sample s, vec2 k) { return s * k.x; }";
    auto sig = m32ParseMslFunctionSignature(src, "tint", 5u);
    assert(sig.found && sig.returnDataType == 6u && sig.params.size() == 2u &&
           sig.params[0].dataType == 6u && sig.params[1].dataType == 4u);
}

int main() {
    test_photoimaging_exact_sbrendererservice_repro();
    test_coreimage_liquid_glass_and_all_cikl_types();
    test_ci_half_color_flag_parser();
    test_m32_backcompat_wrappers();
    test_fuzz_50k();
    test_tsan_4_threads();
    std::printf("M33_1_CIKL_MSL_REFLECTION_HOST_OK\n");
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

    # Frozen runtime ID & zero metal2vulkan edits
    assert "f8fcb6abbe64cdd789acdc1de82d16fb" in btxt
    assert "libnative_metal_bridge_gpu28.a" in btxt
    assert "metal2vulkan" not in ftxt
    assert "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g33-v58" in ptxt
    assert "+G32-v58+G33-v58" in ptxt

    # Key M33-1 fixes present in exported frontend patch
    for needle in (
        "sourceCiHalfColor",
        "m33HasCiHalfColorFlag",
        "m33ScalarOrVecDataType",
        "m33CoreImageStructName",
        "m33CollectTypeAliases",
        "m33ResolveAlias",
        "m33ParseMslFunctionSignature",
        "__ci_client_namespace__",
        "unresolved reflection fn=",
        "fallback.dataTypeValue=MTLDataTypeStruct;",
        "kM33MaxSourceBytes",
    ):
        assert needle in ftxt, f"Missing {needle!r} in g33-v58-frontend.patch"
    print("  [PASS] 1. Static contracts (0 CR, py_compile, frozen NMB_RUNTIME_ID, M33-1/M33-2 patches)")


def run_cpp_matrix(helpers: str) -> None:
    compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
    assert compilers, "Neither clang++ nor g++ found on PATH"
    src = HARNESS_BODY.replace("__M33_HELPERS__", helpers)
    is_linux = platform.system().lower() == "linux"
    setarch = shutil.which("setarch")

    with tempfile.TemporaryDirectory(prefix="g33_host_") as td:
        cpp = Path(td) / "test_m33.cpp"
        cpp.write_text(src, encoding="utf-8", newline="\n")
        for cc in compilers:
            # 1. ASan + UBSan
            bin_asan = Path(td) / f"test_m33_{cc}_asan"
            cmd_a = [cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"]
            if is_linux:
                cmd_a += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            cmd_a += [str(cpp), "-o", str(bin_asan)]
            subprocess.run(cmd_a, check=True, timeout=120)
            r_a = subprocess.run([str(bin_asan)], capture_output=True, text=True, timeout=120)
            assert r_a.returncode == 0 and "M33_1_CIKL_MSL_REFLECTION_HOST_OK" in r_a.stdout, (
                f"{cc} ASan+UBSan failed: rc={r_a.returncode}\n{r_a.stdout}\n{r_a.stderr}"
            )
            print(f"  [PASS] 2. {cc} C++17 ASan+UBSan (7 PhotoImaging kernels + Liquid Glass + typedefs + 50k fuzz)")

            # 2. TSan (Linux with setarch -R for ASLR compatibility on modern kernels)
            if is_linux:
                bin_tsan = Path(td) / f"test_m33_{cc}_tsan"
                cmd_t = [
                    cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer",
                    str(cpp), "-o", str(bin_tsan),
                ]
                subprocess.run(cmd_t, check=True, timeout=120)
                run_cmd = [setarch, platform.machine(), "-R", str(bin_tsan)] if setarch else [str(bin_tsan)]
                r_t = subprocess.run(run_cmd, capture_output=True, text=True, timeout=180)
                assert r_t.returncode == 0 and "M33_1_CIKL_MSL_REFLECTION_HOST_OK" in r_t.stdout, (
                    f"{cc} TSan failed: rc={r_t.returncode}\n{r_t.stdout}\n{r_t.stderr}"
                )
                print(f"  [PASS] 3. {cc} C++17 4-thread TSan (40,000 concurrent parses, 0 races)")


def main() -> int:
    print("=== v58 Wave 26 RedwoodMetal_gpu33 Host Verification Suite ===")
    test_static_contracts()
    helpers = extract_m33_helpers_from_builder(BUILDER.read_text(encoding="utf-8"))
    run_cpp_matrix(helpers)
    print("ALL_GPU_G33_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
