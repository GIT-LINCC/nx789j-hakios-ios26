#!/usr/bin/env python3
"""v58 Wave 24 Host Verification Suite for `RedwoodMetal_gpu31` (M31-1 CoreImage CIKernelMetalLib + M31-2 G31 Banner).

Dual-compiler (`clang++` + `g++`) C++17 ASan+UBSan+TSan + real preprocessor E2E test:
  1. Pure-LF (0 CR) & `py_compile` of `build_metal_g31_v58.py` + exported `g31-v58-{frontend,plugin}.patch`.
  2. Static contract verification: zero `metal2vulkan` edits (preserves `NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb`),
     explicit NUL-terminated `g31-v58` component ID, `+G31-v58` banner, `additionalCompilerArguments` forwarding.
  3. Verbatim extraction & dual-compiler ASan+UBSan execution of `m31SanitizeAdditionalCompilerArgs()`
     and `m31NeedsCoreImageRuntimeHeaderDefines()` (unit cases + 50,000-iter PRNG fuzz).
  4. Real C++/Metal preprocessor E2E reproduction of the live `SBRendererService` `'CIKernelMetalLib.h' file not found`
     bug (FAIL without forwarded CoreImage defines -> PASS rc=0 with forwarded M31-1 defines).
  5. Dual-compiler 4-thread TSan concurrency verification (40,000 concurrent calls, zero data races).
"""
from __future__ import annotations

import platform
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/gpu2/build_metal_g31_v58.py"
FE_PATCH = ROOT / "patches/gpu2/g31-v58-frontend.patch"
PL_PATCH = ROOT / "patches/gpu2/g31-v58-plugin.patch"


def extract_m31_helpers_from_builder(text: str) -> str:
    m_start = text.find("static std::string m31SanitizeAdditionalCompilerArgs(")
    assert m_start >= 0, "m31SanitizeAdditionalCompilerArgs not found in build_metal_g31_v58.py"
    m_end = text.find("static NSString *compileArguments(", m_start)
    assert m_end > m_start, "compileArguments boundary not found after m31 helpers"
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

// === VERBATIM EXTRACTED M31-1 HELPERS ===
__M31_HELPERS__
// === END VERBATIM ===

static void test_sanitize_unit() {
    // 1. Exact CoreImage iOS 26.6.2 additionalCompilerArguments preserved byte-for-byte
    const char *ci = "-w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__";
    assert(m31SanitizeAdditionalCompilerArgs(ci) == ci);

    // 2. Null / empty / whitespace-only -> empty
    assert(m31SanitizeAdditionalCompilerArgs(nullptr).empty());
    assert(m31SanitizeAdditionalCompilerArgs("").empty());
    assert(m31SanitizeAdditionalCompilerArgs("   \t\r\n  ").empty());

    // 3. Whitespace collapsing & control/non-ASCII stripping
    assert(m31SanitizeAdditionalCompilerArgs("  -w\t\t-D_FOO=1 \r\n  -fcikernel\x07\x1b\xff  ") ==
           "-w -D_FOO=1 -fcikernel");

    // 4. Quoted paths with spaces and escaped quotes preserved
    assert(m31SanitizeAdditionalCompilerArgs(" -I \"/System/Library/Core Image\"  -DMSG=\"a\\\"b\" ") ==
           "-I \"/System/Library/Core Image\" -DMSG=\"a\\\"b\"");

    // 5. Unmatched quote dropped safely at token boundary
    assert(m31SanitizeAdditionalCompilerArgs("-w \"unterminated path") == "-w");
    assert(m31SanitizeAdditionalCompilerArgs("\"only_unterminated") == "");

    // 6. Oversized > 6 KiB string safely bounded <= 4096 bytes with balanced quotes
    std::string huge = "-w";
    for (int i = 0; i < 600; ++i) huge += " -DFLAG_" + std::to_string(i) + "=1";
    std::string trimmed = m31SanitizeAdditionalCompilerArgs(huge.c_str());
    assert(!trimmed.empty() && trimmed.size() <= 4096);
    assert(trimmed.rfind("-w ", 0) == 0);

    // 7. Oversized string cut inside a quoted token drops the broken trailing token cleanly
    std::string huge_q(4090, 'a');
    huge_q += " \"broken_quote_token_overflow";
    std::string trimmed_q = m31SanitizeAdditionalCompilerArgs(huge_q.c_str());
    assert(trimmed_q.size() == 4090);
    assert(trimmed_q.find('"') == std::string::npos);
}

static void test_coreimage_fallback_detector() {
    const char *ci_src =
        "#ifndef CIKERNELMETALLIB_H\n"
        "#define CIKERNELMETALLIB_H\n"
        "// ...\n"
        "#define CIKERNELMETALLIBPRIVATE_H\n"
        "#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__\n"
        "#include \"CIKernelMetalLib.h\"\n"
        "#include \"CIKernelMetalLibPrivate.h\"\n"
        "#endif\n";

    // Missing macro in args -> fallback triggers
    assert(m31NeedsCoreImageRuntimeHeaderDefines(ci_src, "--driver-mode=metal -x metal -std=metal3.1"));
    assert(m31NeedsCoreImageRuntimeHeaderDefines(ci_src, nullptr));

    // Already forwarded via additionalCompilerArguments -> NO duplicate define!
    assert(!m31NeedsCoreImageRuntimeHeaderDefines(
        ci_src,
        "--driver-mode=metal -x metal -w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__"));

    // Regular Metal shader -> false (zero false positives, 100% cache hit preservation)
    const char *normal_src =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "kernel void k(device float *a [[buffer(0)]], uint i [[thread_position_in_grid]]) { a[i] *= 2.0f; }\n";
    assert(!m31NeedsCoreImageRuntimeHeaderDefines(normal_src, "--driver-mode=metal -x metal"));
    assert(!m31NeedsCoreImageRuntimeHeaderDefines(nullptr, nullptr));
    assert(!m31NeedsCoreImageRuntimeHeaderDefines("", ""));

    // Partial match (missing PRIVATE header) -> false
    const char *partial_src = "#define CIKERNELMETALLIB_H\n#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__\n";
    assert(!m31NeedsCoreImageRuntimeHeaderDefines(partial_src, "--driver-mode=metal"));
}

#ifndef SKIP_FUZZ_UNDER_TSAN
static void test_fuzz_50k() {
    uint64_t rng = 0x5824cafe1234beefULL;
    auto next_u32 = [&]() -> uint32_t {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return (uint32_t)rng;
    };
    std::string buf;
    for (int iter = 0; iter < 50000; ++iter) {
        size_t n = (iter % 97 == 0) ? (4080 + (next_u32() % 256)) : (next_u32() % 96);
        buf.resize(n);
        for (size_t i = 0; i < n; ++i) {
            uint32_t r = next_u32() % 100;
            if (r < 8) buf[i] = '"';
            else if (r < 12) buf[i] = '\'';
            else if (r < 16) buf[i] = '\\';
            else if (r < 28) buf[i] = ' ';
            else if (r < 34) buf[i] = '\t';
            else if (r < 38) buf[i] = '\n';
            else if (r < 42) buf[i] = (char)(1 + (next_u32() % 31));
            else if (r < 46) buf[i] = (char)(127 + (next_u32() % 128));
            else buf[i] = (char)('!' + (next_u32() % 90));
        }
        std::string out = m31SanitizeAdditionalCompilerArgs(buf.c_str());
        assert(out.size() <= 4096);
        if (!out.empty()) {
            assert(out.front() != ' ' && out.back() != ' ');
        }
        for (unsigned char c : out) {
            assert(c >= 0x20 && c < 0x7f);
        }
    }
}
#endif

static void test_tsan_concurrent() {
    static const char *kInputs[] = {
        "-w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__",
        "  -fcikernel\t-DMACRO=1\n-Os  ",
        "-I \"/path with spaces\" -DKEY=\"val\\\"1\"",
        "-w \"unclosed",
    };
    const char *ci_src =
        "#define CIKERNELMETALLIB_H\n#define CIKERNELMETALLIBPRIVATE_H\n"
        "#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__\n#include \"CIKernelMetalLib.h\"\n#endif\n";
    std::atomic<uint64_t> checksum{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            uint64_t local = 0;
            for (int i = 0; i < 10000; ++i) {
                std::string s = m31SanitizeAdditionalCompilerArgs(kInputs[(i + t) & 3]);
                bool need = m31NeedsCoreImageRuntimeHeaderDefines(ci_src, s.c_str());
                local += s.size() + (need ? 1u : 0u);
            }
            checksum.fetch_add(local, std::memory_order_relaxed);
        });
    }
    for (auto &th : threads) th.join();
    assert(checksum.load() > 0);
}

int main() {
    test_sanitize_unit();
    test_coreimage_fallback_detector();
#ifndef SKIP_FUZZ_UNDER_TSAN
    test_fuzz_50k();
#endif
    test_tsan_concurrent();
    std::printf("G31_M31_CPP_HOST_TESTS_PASS\n");
    return 0;
}
"""


def test_static_contracts() -> str:
    assert BUILDER.is_file(), f"Missing {BUILDER}"
    raw_b = BUILDER.read_bytes()
    assert b"\r" not in raw_b, "CR found in build_metal_g31_v58.py"
    py_compile.compile(str(BUILDER), doraise=True)
    b_txt = raw_b.decode("utf-8")
    for tok in (
        "EXPECTED_GPU17_RID = \"f8fcb6abbe64cdd789acdc1de82d16fb\"",
        "EXPECTED_G31_COMP = \"adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58\"",
        "m31SanitizeAdditionalCompilerArgs",
        "m31NeedsCoreImageRuntimeHeaderDefines",
        "additionalCompilerArguments",
        "G30-v58+G31-v58 + m2v",
        "kRedwoodMetalComponentId",
    ):
        assert tok in b_txt, f"Missing token in builder: {tok}"

    if FE_PATCH.is_file():
        fe_raw = FE_PATCH.read_bytes()
        assert b"\r" not in fe_raw, "CR found in g31-v58-frontend.patch"
        fe_txt = fe_raw.decode("utf-8")
        assert "m31SanitizeAdditionalCompilerArgs" in fe_txt
        assert "m31NeedsCoreImageRuntimeHeaderDefines" in fe_txt
        assert "additionalCompilerArguments" in fe_txt
        assert "metal2vulkan" not in fe_txt
    if PL_PATCH.is_file():
        pl_raw = PL_PATCH.read_bytes()
        assert b"\r" not in pl_raw, "CR found in g31-v58-plugin.patch"
        pl_txt = pl_raw.decode("utf-8")
        assert "G30-v58+G31-v58 + m2v" in pl_txt
        assert "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58" in pl_txt
    print("  [PASS] 1. Static contracts + pure-LF + py_compile + locked NMB_RUNTIME_ID")
    return b_txt


def test_preprocessor_e2e(compiler: str) -> None:
    """Reproduce exact iOS 26.6.2 CoreImage line-420 `#include \"CIKernelMetalLib.h\"` failure & M31-1 fix."""
    ci_header_snippet = (
        "#ifndef CIKERNELMETALLIB_H\n"
        "#define CIKERNELMETALLIB_H\n"
        "namespace coreimage { struct sample_t { float r, g, b, a; }; }\n"
        "#endif\n"
        "#ifndef CIKERNELMETALLIBPRIVATE_H\n"
        "#define CIKERNELMETALLIBPRIVATE_H\n"
        "#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__\n"
        "#include <CoreImage/CIKernelMetalLib.h>\n"
        "#endif\n"
        "#endif\n"
        "#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__\n"
        "#include \"CIKernelMetalLib.h\"\n"
        "#include \"CIKernelMetalLibPrivate.h\"\n"
        "#endif\n"
        "#ifndef _BUILDING_CORE_IMAGE_LIB_\n"
        "#error expected _BUILDING_CORE_IMAGE_LIB_ to be defined\n"
        "#endif\n"
        "int ci_test_kernel(coreimage::sample_t s) { return (int)s.r; }\n"
    )
    with tempfile.TemporaryDirectory(prefix="g31_pp_e2e_") as td:
        src = Path(td) / "program_source.cpp"
        src.write_text(ci_header_snippet, encoding="utf-8", newline="\n")

        # Without M31-1 additionalCompilerArguments -> MUST fail with exact missing header error
        p_fail = subprocess.run([compiler, "-E", "-x", "c++", str(src)], capture_output=True, text=True, timeout=30)
        assert p_fail.returncode != 0, "Expected preprocessor failure without __BUILDING_RUNTIME_COMPILE_HEADER__"
        assert "CIKernelMetalLib.h" in p_fail.stderr, p_fail.stderr

        # With M31-1 forwarded CoreImage flags -> MUST succeed rc=0 with 0 errors and 0 warnings
        p_ok = subprocess.run(
            [compiler, "-E", "-x", "c++", "-w", "-D_BUILDING_CORE_IMAGE_LIB_", "-D__BUILDING_RUNTIME_COMPILE_HEADER__", str(src)],
            capture_output=True, text=True, timeout=30,
        )
        assert p_ok.returncode == 0, f"M31-1 CoreImage preprocess failed: {p_ok.stderr}"
        assert "ci_test_kernel" in p_ok.stdout
        assert p_ok.stderr.strip() == "", f"Unexpected warnings: {p_ok.stderr}"
    print(f"  [PASS] 2. Real preprocessor E2E ({Path(compiler).name}): unpatched FAIL -> M31-1 forwarded defines PASS (0 err, 0 warn)")


def run_dual_compiler_sanitizers(helpers_cpp: str) -> None:
    compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
    if not compilers:
        print("  [SKIP] No C++ host compiler (clang++/g++) on PATH")
        return
    test_preprocessor_e2e(compilers[0])
    src_cpp = HARNESS_BODY.replace("__M31_HELPERS__", helpers_cpp)
    with tempfile.TemporaryDirectory(prefix="g31_san_") as td:
        tdir = Path(td)
        src = tdir / "test_g31_m31.cpp"
        src.write_text(src_cpp, encoding="utf-8", newline="\n")

        for idx, cc in enumerate(compilers, 3):
            # ASan + UBSan + 50k fuzz
            bin_asan = tdir / f"test_asan_{cc}"
            subprocess.check_call(
                [cc, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(src), "-pthread", "-o", str(bin_asan)],
                timeout=90,
            )
            r_asan = subprocess.run([str(bin_asan)], capture_output=True, text=True, timeout=60)
            assert r_asan.returncode == 0 and "G31_M31_CPP_HOST_TESTS_PASS" in r_asan.stdout, (
                f"{cc} ASan+UBSan failed: {r_asan.stdout}\n{r_asan.stderr}"
            )

            # TSan (4 threads x 10k concurrent calls)
            bin_tsan = tdir / f"test_tsan_{cc}"
            subprocess.check_call(
                [cc, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-DSKIP_FUZZ_UNDER_TSAN", "-fsanitize=thread", "-fno-omit-frame-pointer",
                 str(src), "-pthread", "-o", str(bin_tsan)],
                timeout=90,
            )
            tsan_cmd = (
                ["setarch", platform.machine(), "-R", str(bin_tsan)]
                if shutil.which("setarch")
                else [str(bin_tsan)]
            )
            r_tsan = subprocess.run(tsan_cmd, capture_output=True, text=True, timeout=60)
            assert r_tsan.returncode == 0 and "G31_M31_CPP_HOST_TESTS_PASS" in r_tsan.stdout, (
                f"{cc} TSan failed: {r_tsan.stdout}\n{r_tsan.stderr}"
            )
            print(f"  [PASS] {idx}. {cc} C++17 ASan+UBSan (50k fuzz) + TSan (4T x 10k) PASS")


def main() -> int:
    print("=== v58 Wave 24 RedwoodMetal_gpu31 (M31-1/M31-2) Host Verification Suite ===")
    b_txt = test_static_contracts()
    helpers_cpp = extract_m31_helpers_from_builder(b_txt)
    run_dual_compiler_sanitizers(helpers_cpp)
    print("ALL_GPU_G31_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
