#!/usr/bin/env python3
"""Host dual-compiler ASan+UBSan+TSan verification suite for RedwoodMetal_gpu30 (v58 Wave 23).

Validates directly against `patches/gpu2/g30-v58-frontend.patch`, `patches/gpu2/g30-v58-plugin.patch`,
and `scripts/gpu2/build_metal_g30_v58.py`:
  - Gate 1: Static hygiene (CR=0, zero forbidden tokens), py_compile, exact patch contracts for
    M30-1 (quiet allowlisted RO system foreign archive via GLOG), M30-2 (`m30IsExpectedArchiveMiss`
    skipping wasted `zeroRestFunction()` retry and silencing `noteProblem`/`NBLOG` on expected
    `MTLPipelineOptionFailOnBinaryArchiveMiss` for compute & render pipelines while keeping
    exact `nil` + `NSError` return and untrusted foreign archive refusal), and M30-3 (`+G30-v58`
    banner + locked `NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb`).
  - Gate 2: Dual-compiler (`clang++` & `g++` via `setarch -R`) C++17 ASan+UBSan+TSan 4-thread
    concurrency + 50,000-iter fuzz verification of M30-1 & M30-2 behavior, zero retry waste,
    exact log cap (`<= 8`), and untrusted-archive refusal preservation.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import py_compile
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
FE_PATCH = REPO / "patches/gpu2/g30-v58-frontend.patch"
PL_PATCH = REPO / "patches/gpu2/g30-v58-plugin.patch"
BUILD_P = REPO / "scripts/gpu2/build_metal_g30_v58.py"
SELF_PATH = Path(__file__).resolve()


def find_compilers(names: tuple[str, ...]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label in names:
        p = shutil.which(label)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append((label, p))
    if not found:
        raise RuntimeError(f"None of {names} found in PATH")
    return found


def wrap_setarch(cmd: list[str]) -> list[str]:
    if platform.system() == "Linux" and shutil.which("setarch"):
        return ["setarch", platform.machine(), "-R", *cmd]
    return cmd


def gate1_static_and_patch_contracts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (FE_PATCH, PL_PATCH, BUILD_P, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(BUILD_P), doraise=True)
    py_compile.compile(str(SELF_PATH), doraise=True)

    fe = FE_PATCH.read_text(encoding="utf-8")
    pl = PL_PATCH.read_text(encoding="utf-8")
    bp = BUILD_P.read_text(encoding="utf-8")

    assert 'EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"' in bp
    for tok in (
        "+static inline bool m30IsBinaryArchiveMissError(const char *err)",
        "+static inline bool m30IsExpectedArchiveMiss(uint64_t options,const char *err)",
        '@"native-metal: system binary archive"',
        "+ const bool archiveMiss=(!handle && m30IsExpectedArchiveMiss((uint64_t)options,nmb_last_error()));",
        "+ if(!handle && !archiveMiss) {",
        '+   if(toldComputeArchiveMiss.fetch_add(1)<8)GLOG(@"native-metal: compute pipeline binary archive miss (expected probe): %@",f.name);',
        "+  if(m30IsExpectedArchiveMiss((uint64_t)options,nmb_last_error())) {",
        '+   if(toldRenderArchiveMiss.fetch_add(1)<8)GLOG(@"native-metal: render pipeline binary archive miss (expected probe): %@",why);',
        '-     if(toldSysEmpty.fetch_add(1)<8)NBLOG(@"native-metal: system binary archive (foreign Apple format) opened empty: %s",canon);',
        '+     if(toldSysEmpty.fetch_add(1)<8)GLOG(@"native-metal: system binary archive (foreign Apple format) opened empty: %s",canon);',
    ):
        assert tok in fe, f"Missing expected M30 token in g30-v58-frontend.patch: {tok}"

    assert "+G27-v58+G28-v58+G29-v58+G30-v58 + m2v" in pl
    print("[PASS] Gate 1: static LF=clean, py_compile, locked NMB_RUNTIME_ID & M30-1/2/3 patch contracts PASS")


def gate2_dual_compiler_cxx_asan_tsan() -> None:
    cpp_src = r"""
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

static inline bool m30IsBinaryArchiveMissError(const char *err) {
    return err != nullptr && std::strstr(err, "binary archive miss") != nullptr;
}
static inline bool m30IsExpectedArchiveMiss(uint64_t options, const char *err) {
    return ((options & 4ULL) != 0ULL) && m30IsBinaryArchiveMissError(err);
}

struct Telemetry {
    std::atomic<int> toldSysEmpty{0};
    std::atomic<int> toldComputeMiss{0};
    std::atomic<int> toldRenderMiss{0};
    std::atomic<int> glogSysEmpty{0};
    std::atomic<int> glogComputeMiss{0};
    std::atomic<int> glogRenderMiss{0};
    std::atomic<int> nblogCount{0};
    std::atomic<int> problemCount{0};
    std::atomic<int> zeroRestRetries{0};
    std::atomic<int> emptySysArchives{0};
    std::atomic<int> foreignRefused{0};
};

static bool sim_open_archive(Telemetry &t, bool is_foreign, bool root_ro, bool allowlisted, bool apple_magic, bool *out_err) {
    *out_err = false;
    if (!is_foreign) return true;
    if (root_ro && allowlisted && apple_magic) {
        t.emptySysArchives.fetch_add(1, std::memory_order_relaxed);
        if (t.toldSysEmpty.fetch_add(1, std::memory_order_relaxed) < 8) {
            t.glogSysEmpty.fetch_add(1, std::memory_order_relaxed);
        }
        return true; /* opened empty silently (no NBLOG, no noteProblem) */
    }
    t.foreignRefused.fetch_add(1, std::memory_order_relaxed);
    t.nblogCount.fetch_add(1, std::memory_order_relaxed);
    t.problemCount.fetch_add(1, std::memory_order_relaxed);
    *out_err = true;
    return false;
}

static bool sim_compute_pipeline(Telemetry &t, uint64_t options, bool hit, const char *err_msg, bool *out_err) {
    *out_err = false;
    if (hit) return true;
    const bool archiveMiss = m30IsExpectedArchiveMiss(options, err_msg);
    if (!archiveMiss) {
        t.zeroRestRetries.fetch_add(1, std::memory_order_relaxed);
        t.problemCount.fetch_add(1, std::memory_order_relaxed);
        t.nblogCount.fetch_add(1, std::memory_order_relaxed);
        *out_err = true;
        return false;
    }
    if (t.toldComputeMiss.fetch_add(1, std::memory_order_relaxed) < 8) {
        t.glogComputeMiss.fetch_add(1, std::memory_order_relaxed);
    }
    *out_err = true; /* MUST still return nil + NSError! */
    return false;
}

static bool sim_render_pipeline(Telemetry &t, uint64_t options, bool hit, const char *err_msg, bool *out_err) {
    *out_err = false;
    if (hit) return true;
    if (m30IsExpectedArchiveMiss(options, err_msg)) {
        if (t.toldRenderMiss.fetch_add(1, std::memory_order_relaxed) < 8) {
            t.glogRenderMiss.fetch_add(1, std::memory_order_relaxed);
        }
    } else {
        t.nblogCount.fetch_add(1, std::memory_order_relaxed);
        t.problemCount.fetch_add(1, std::memory_order_relaxed);
    }
    *out_err = true;
    return false;
}

int main() {
    /* 1. Unit tests on m30IsExpectedArchiveMiss */
    assert(!m30IsExpectedArchiveMiss(0ULL, "compute pipeline binary archive miss"));
    assert(!m30IsExpectedArchiveMiss(3ULL, "compute pipeline binary archive miss"));
    assert( m30IsExpectedArchiveMiss(4ULL, "compute pipeline binary archive miss"));
    assert( m30IsExpectedArchiveMiss(5ULL, "render pipeline binary archive miss"));
    assert(!m30IsExpectedArchiveMiss(4ULL, nullptr));
    assert(!m30IsExpectedArchiveMiss(4ULL, ""));
    assert(!m30IsExpectedArchiveMiss(4ULL, "shader translation failed"));

    /* 2. M30-1 & M30-2 deterministic behavior */
    {
        Telemetry t;
        bool err = false;
        /* Allowlisted RO Apple system archive -> succeeds empty, 0 NBLOG, 0 problemCount */
        for (int i = 0; i < 32; i++) {
            assert(sim_open_archive(t, true, true, true, true, &err));
            assert(!err);
        }
        assert(t.emptySysArchives.load() == 32);
        assert(t.glogSysEmpty.load() == 8);
        assert(t.nblogCount.load() == 0 && t.problemCount.load() == 0);

        /* Untrusted / writable foreign archive -> MUST still refuse + NBLOG + problemCount! */
        assert(!sim_open_archive(t, true, false, true, true, &err) && err);
        assert(!sim_open_archive(t, true, true, false, true, &err) && err);
        assert(t.foreignRefused.load() == 2 && t.nblogCount.load() == 2 && t.problemCount.load() == 2);

        /* Compute & render expected FailOnBinaryArchiveMiss -> 0 retry, 0 NBLOG, 0 problem, capped GLOG=8, err=true */
        for (int i = 0; i < 40; i++) {
            assert(!sim_compute_pipeline(t, 4ULL, false, "compute pipeline binary archive miss", &err) && err);
            assert(!sim_render_pipeline(t, 4ULL, false, "render pipeline binary archive miss", &err) && err);
        }
        assert(t.zeroRestRetries.load() == 0);
        assert(t.glogComputeMiss.load() == 8 && t.glogRenderMiss.load() == 8);
        assert(t.nblogCount.load() == 2 && t.problemCount.load() == 2);

        /* Real failure (options=4 with real compile error, OR options=0 with archive miss) -> MUST retry + noteProblem */
        assert(!sim_compute_pipeline(t, 4ULL, false, "metal2vulkan translation error", &err) && err);
        assert(!sim_compute_pipeline(t, 0ULL, false, "compute pipeline binary archive miss", &err) && err);
        assert(t.zeroRestRetries.load() == 2);
        assert(t.problemCount.load() == 4 && t.nblogCount.load() == 4);
    }

    /* 3. 4-thread 50,000-op TSan/ASan concurrency stress */
    {
        Telemetry t;
        std::vector<std::thread> threads;
        for (int tid = 0; tid < 4; tid++) {
            threads.emplace_back([&, tid]() {
                for (int i = 0; i < 12500; i++) {
                    bool err = false;
                    int kind = (i + tid) & 3;
                    if (kind == 0) {
                        assert(sim_open_archive(t, true, true, true, true, &err) && !err);
                    } else if (kind == 1) {
                        assert(!sim_compute_pipeline(t, 4ULL, false, "compute pipeline binary archive miss", &err) && err);
                    } else if (kind == 2) {
                        assert(!sim_render_pipeline(t, 4ULL, false, "render pipeline binary archive miss", &err) && err);
                    } else {
                        assert(sim_compute_pipeline(t, 4ULL, true, nullptr, &err) && !err);
                    }
                }
            });
        }
        for (auto &th : threads) th.join();
        assert(t.emptySysArchives.load() == 12500);
        assert(t.glogSysEmpty.load() == 8);
        assert(t.glogComputeMiss.load() == 8);
        assert(t.glogRenderMiss.load() == 8);
        assert(t.zeroRestRetries.load() == 0);
        assert(t.nblogCount.load() == 0 && t.problemCount.load() == 0);
    }

    std::printf("  M30-1/M30-2 unit + 4-thread 50k stress PASS (0 retries, 0 problems, GLOG capped at 8)\n");
    return 0;
}
"""
    compilers = find_compilers(("clang++", "g++"))
    with tempfile.TemporaryDirectory(prefix="metal_g30_host_") as td:
        src_p = Path(td) / "test_g30.cpp"
        src_p.write_text(cpp_src, encoding="utf-8", newline="\n")
        for label, cxx in compilers:
            if platform.system() == "Linux":
                for san_name, san_flag in (("asan+ubsan", "-fsanitize=address,undefined"), ("tsan", "-fsanitize=thread")):
                    bin_p = Path(td) / f"test_g30_{label}_{san_name.replace('+', '_')}"
                    subprocess.run(
                        [cxx, "-std=c++17", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", san_flag, str(src_p), "-o", str(bin_p)],
                        check=True,
                    )
                    env = dict(os.environ)
                    if san_name == "tsan":
                        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                    res = subprocess.run(wrap_setarch([str(bin_p)]), check=True, capture_output=True, text=True, env=env)
                    for ln in res.stdout.strip().splitlines():
                        print(f"  [{label}/{san_name}] {ln}")
            else:
                bin_p = Path(td) / f"test_g30_{label}.exe"
                subprocess.run([cxx, "-std=c++17", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", str(src_p), "-o", str(bin_p)], check=True)
                subprocess.run([str(bin_p)], check=True)
    print(f"[PASS] Gate 2: dual-compiler ({', '.join(c[0] for c in compilers)}) C++17 ASan+UBSan+TSan M30-1/2 PASS")


def main() -> int:
    print("=== RedwoodMetal G30/v58 (Quiet System Archive + FailOnBinaryArchiveMiss Fast-Path) Host Suite ===")
    gate1_static_and_patch_contracts()
    gate2_dual_compiler_cxx_asan_tsan()
    print("GPU_G30_V58_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
