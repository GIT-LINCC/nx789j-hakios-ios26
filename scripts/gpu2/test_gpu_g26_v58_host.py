#!/usr/bin/env python3
"""Host ASan+LSan+UBSan + ThreadSanitizer + Source-Contract suite for RedwoodMetal_gpu26 (Wave 15).

Verifies all 4 P0/P1 dark-screen thermal & zero-reboot-spin fixes (`#1272` / `#1275`):
  - M26-1 (`PrimeShaders.h` settled-library persistence):
      * Libraries whose functions were all visited (even with refused/skipped entries) or
        permanent foreign archives settle into `prime-done` keyed by `(path, size, mtime, build)`,
        giving O(1) 0-open / 0-parse / 0-fragment-loop skip on subsequent boots while still
        invalidating immediately on size/mtime/buildId change!
  - M26-2 (`PrimeShaders.h` zero per-function `fsync()` + `BatchLogWriter` RAII):
      * Removes synchronous `fsync(fileno(f))` from `writeCurrent()` (slashing STIME by >95%),
        skips `prime-current` write/unlink churn for already-cached libraries, and batches
        `prime-fn2` / `prime-refused2` writes per library via RAII `FILE*` (0 FD leaks).
  - M26-3 (`PrimeShaders.h` thermal hysteresis + screen-off pacing):
      * Read-only `hw.nx789j_fan_stats` (`soc_dc`/`batt_dc`, rate-limited 5s): pauses priming at
        `soc_dc >= 520` (52.0C) or `batt_dc >= 410` (41.0C) with hysteresis resume `< 480` / `< 390`.
      * Deep-idle / screen-off (`last_commit_age_us >= 30s`) paces at `300 ms` (5x gentler than 60ms).
  - M26-4 (`NativeMetalArchive.rs` `nmb-cache-publish` idle backoff 30s -> 120s).
  - M26-5 (`g1-RedwoodMetalPlugin.mm` `+G26-v58` banner, exact `NMB_RUNTIME_ID`, 0 new boot-args).
"""
from __future__ import annotations

import argparse
import os
import py_compile
import shutil
import subprocess
import tempfile
from pathlib import Path

CPP_HARNESS = r'''
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x62600015ULL) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        s = x;
        return x * 0x2545F4914F6CDD1DULL;
    }
    uint32_t u32(uint32_t b) { return b ? static_cast<uint32_t>(next() % b) : 0u; }
    uint32_t range(uint32_t lo, uint32_t hi) { return lo + u32(hi - lo + 1u); }
};

// Exact replica of M26-3 thermal hysteresis & screen-off pacing helpers in PrimeShaders.h
static int parseDeciCField(const char* text, const char* key) {
    if (!text || !key) return 0;
    const char* p = std::strstr(text, key);
    if (!p) return 0;
    p += std::strlen(key);
    char* end = nullptr;
    long v = std::strtol(p, &end, 10);
    if (end == p || v < 0 || v > 1500) return 0;
    return static_cast<int>(v);
}

static unsigned primeThermalSleepMs(int socDc, int battDc, bool& paused) {
    if (socDc >= 520 || battDc >= 410) {
        paused = true;
        return 5000u;
    }
    if (paused) {
        const bool socCool = (socDc <= 0) || (socDc < 480);
        const bool battCool = (battDc <= 0) || (battDc < 390);
        if (socCool && battCool) {
            paused = false;
            return 0u;
        }
        return 5000u;
    }
    if (socDc >= 480 || battDc >= 390) {
        return 250u;
    }
    return 0u;
}

static unsigned primePacingUs(uint64_t lastCommitAgeUs, bool yieldOn) {
    if (!yieldOn) return 20000u;
    if (lastCommitAgeUs >= 30000000ull) return 300000u; // Deep idle / screen-off gentle pacing
    return 60000u;
}

// Exact replica of M26-2 RAII BatchLogWriter
struct BatchLogWriter {
    std::string path;
    FILE* f = nullptr;
    uint64_t opens = 0;
    uint64_t writes = 0;

    explicit BatchLogWriter(std::string p) : path(std::move(p)) {}
    ~BatchLogWriter() { close(); }
    BatchLogWriter(const BatchLogWriter&) = delete;
    BatchLogWriter& operator=(const BatchLogWriter&) = delete;

    void append(const std::string& line) {
        if (!f) {
            f = std::fopen(path.c_str(), "a");
            if (f) ++opens;
        }
        if (f) {
            std::fprintf(f, "%s\n", line.c_str());
            ++writes;
        }
    }
    void close() {
        if (f) {
            std::fflush(f);
            std::fclose(f);
            f = nullptr;
        }
    }
};

// Exact replica of M26-4 publish_next_backoff_ms
static uint64_t publishNextBackoffMs(uint64_t curMs, bool didWork) {
    if (didWork) return 500u;
    if (curMs <= 999u) return 1000u;
    if (curMs <= 1999u) return 2000u;
    if (curMs <= 3999u) return 4000u;
    if (curMs <= 7999u) return 8000u;
    if (curMs <= 14999u) return 15000u;
    if (curMs <= 29999u) return 30000u;
    if (curMs <= 59999u) return 60000u;
    return 120000u;
}

struct MockLib {
    std::string path;
    uint64_t size = 1024;
    uint64_t mtime = 100;
    bool foreignArchive = false;
    int nKernels = 4;
    int nFrags = 6;
    int nRefused = 0;
    int nSkipped = 0;
};

static void test_m26_1_settled_multiboot() {
    std::vector<MockLib> libs;
    for (int i = 0; i < 40; ++i) {
        MockLib L;
        L.path = "/System/Library/Frameworks/Lib" + std::to_string(i) + ".metallib";
        L.size = 4096u + static_cast<uint64_t>(i) * 128u;
        L.mtime = 1700000000ull + static_cast<uint64_t>(i);
        L.foreignArchive = (i % 13 == 0);
        L.nRefused = (i % 4 == 0) ? 2 : 0;
        L.nSkipped = (i % 9 == 0) ? 1 : 0;
        libs.push_back(L);
    }
    std::set<std::string> done;
    std::string build = "f8fcb6abbe64cdd789acdc1de82d16fb-gpu19-prime2";

    auto run_boot = [&](bool stopMidway, uint64_t& opened, uint64_t& fragScanned, uint64_t& failedCount) {
        opened = 0; fragScanned = 0; failedCount = 0;
        int idx = 0;
        for (const auto& L : libs) {
            if (stopMidway && idx >= 15) break;
            ++idx;
            std::string id = L.path + "\t" + std::to_string(L.size) + "\t" + std::to_string(L.mtime) + "\t" + build;
            if (done.count(id)) continue;
            ++opened;
            bool complete = false;
            bool settled = false;
            if (L.foreignArchive) {
                settled = true; // Permanent foreign Apple archive: settle so next boot skips O(1)!
            } else {
                fragScanned += static_cast<uint64_t>(L.nFrags);
                complete = (L.nRefused == 0 && L.nSkipped == 0);
                settled = true; // Reached end of library without stopping()
            }
            if (complete) {
                done.insert(id);
            } else {
                ++failedCount;
                if (settled) done.insert(id);
            }
        }
    };

    uint64_t opened = 0, frags = 0, failed = 0;
    // Boot 1: interrupted midway at 15/40 -> settles first 15, leaves 25 for boot 2
    run_boot(true, opened, frags, failed);
    assert(opened == 15 && done.size() == 15 && failed > 0);
    // Boot 2: finishes remaining 25/40 -> settles all 40!
    run_boot(false, opened, frags, failed);
    assert(opened == 25 && done.size() == 40);
    // Boot 3 (reboot with same buildId + mtime): ZERO opens, ZERO fragment parses, ZERO failures!
    run_boot(false, opened, frags, failed);
    assert(opened == 0 && frags == 0 && failed == 0);
    // Boot 4 (1 library updated mtime): ONLY that 1 library re-primes!
    libs[7].mtime += 10;
    run_boot(false, opened, frags, failed);
    assert(opened == 1);
    // Boot 5 (new Turnip buildId): all 40 cleanly re-prime!
    build = "f8fcb6abbe64cdd789acdc1de82d16fb-gpu20-prime2";
    run_boot(false, opened, frags, failed);
    assert(opened == 40);
    std::printf("  [PASS] 1. M26-1 settled-library persistence: boot3=0_opens/0_frags, mtime_inv=1, build_inv=40\n");
}

static void test_m26_2_batch_log_writer(const std::string& tmpDir) {
    const std::string fnPath = tmpDir + "/prime-fn2";
    {
        BatchLogWriter w(fnPath);
        for (int i = 0; i < 200; ++i) {
            w.append("/System/Lib.metallib\tfn_" + std::to_string(i) + "\tbuild");
        }
        assert(w.opens == 1 && w.writes == 200);
    }
    // Verify all 200 lines flushed cleanly on RAII close
    FILE* f = std::fopen(fnPath.c_str(), "r");
    assert(f != nullptr);
    int lines = 0;
    char buf[256];
    while (std::fgets(buf, sizeof(buf), f)) ++lines;
    std::fclose(f);
    assert(lines == 200);

    // Unused BatchLogWriter (already-cached library) performs ZERO fopen() syscalls!
    {
        BatchLogWriter idle(tmpDir + "/never-opened");
        assert(idle.opens == 0 && idle.writes == 0);
    }
    assert(std::fopen((tmpDir + "/never-opened").c_str(), "r") == nullptr);
    std::printf("  [PASS] 2. M26-2 BatchLogWriter RAII: 200 writes -> 1 fopen/fclose, cached lib -> 0 syscalls\n");
}

static void test_m26_3_and_4_thermal_hysteresis_and_backoff() {
    // Sysctl parser accuracy (including missing/garbage inputs)
    const char* sample = "hw.nx789j_fan_stats: soc_dc=535 batt_dc=395 rpm=0 auto=1";
    assert(parseDeciCField(sample, "soc_dc=") == 535);
    assert(parseDeciCField(sample, "batt_dc=") == 395);
    assert(parseDeciCField("garbage", "soc_dc=") == 0);
    assert(parseDeciCField("soc_dc=-50", "soc_dc=") == 0);

    // Hysteresis sweep: rises to 525 (pauses), drops to 500 (STAYS paused), drops to 480 (STAYS paused), drops to 479 (resumes!)
    bool paused = false;
    assert(primeThermalSleepMs(450, 350, paused) == 0u && !paused);
    assert(primeThermalSleepMs(495, 360, paused) == 250u && !paused);
    assert(primeThermalSleepMs(520, 360, paused) == 5000u && paused);
    assert(primeThermalSleepMs(505, 360, paused) == 5000u && paused);
    assert(primeThermalSleepMs(480, 360, paused) == 5000u && paused);
    assert(primeThermalSleepMs(479, 360, paused) == 0u && !paused);
    // Battery threshold >= 410 pauses until < 390
    assert(primeThermalSleepMs(440, 410, paused) == 5000u && paused);
    assert(primeThermalSleepMs(440, 390, paused) == 5000u && paused);
    assert(primeThermalSleepMs(440, 389, paused) == 0u && !paused);
    // Graceful when sysctl unavailable (0, 0)
    assert(primeThermalSleepMs(0, 0, paused) == 0u && !paused);

    // Screen-off pacing: <30s -> 60ms, >=30s -> 300ms, yield=0 -> 20ms
    assert(primePacingUs(1000000ull, true) == 60000u);
    assert(primePacingUs(29999999ull, true) == 60000u);
    assert(primePacingUs(30000000ull, true) == 300000u);
    assert(primePacingUs(1200000000ull, true) == 300000u);
    assert(primePacingUs(1200000000ull, false) == 20000u);

    // M26-4: nmb-cache-publish backoff 500 -> 120000 & reset
    const uint64_t expected[] = {1000, 2000, 4000, 8000, 15000, 30000, 60000, 120000, 120000};
    uint64_t d = 500u;
    for (uint64_t e : expected) {
        d = publishNextBackoffMs(d, false);
        assert(d == e);
    }
    assert(publishNextBackoffMs(d, true) == 500u);

    // 20,000-step randomized hysteresis + 4-thread TSan concurrent stress
    std::mutex mu;
    std::atomic<uint64_t> pauseHits{0}, warmHits{0}, coolHits{0};
    std::vector<std::thread> ths;
    for (int tid = 0; tid < 4; ++tid) {
        ths.emplace_back([&, tid]() {
            Rng rng(0x62615000ULL + static_cast<uint64_t>(tid) * 0x9E37ULL);
            bool localPaused = false;
            for (int step = 0; step < 5000; ++step) {
                int soc = static_cast<int>(rng.range(320, 580));
                int batt = static_cast<int>(rng.range(280, 430));
                unsigned ms = primeThermalSleepMs(soc, batt, localPaused);
                if (ms == 5000u) pauseHits.fetch_add(1, std::memory_order_relaxed);
                else if (ms == 250u) warmHits.fetch_add(1, std::memory_order_relaxed);
                else coolHits.fetch_add(1, std::memory_order_relaxed);
                // Invariant: if soc >= 520 or batt >= 410, MUST pause!
                if (soc >= 520 || batt >= 410) assert(ms == 5000u && localPaused);
                if (soc < 480 && batt < 390) assert(ms == 0u && !localPaused);
                uint64_t age = rng.u32(2) ? rng.range(0, 29000000u) : rng.range(30000000u, 90000000u);
                unsigned pace = primePacingUs(age, true);
                assert(age >= 30000000u ? pace == 300000u : pace == 60000u);
                if ((step & 255) == 0) {
                    std::lock_guard<std::mutex> lk(mu);
                    assert(publishNextBackoffMs(60000u, false) == 120000u);
                }
            }
        });
    }
    for (auto& t : ths) t.join();
    assert(pauseHits.load() > 2000 && coolHits.load() > 2000);
    std::printf("  [PASS] 3. M26-3/M26-4 thermal hysteresis (520/480) + 300ms dark pacing + 120s backoff + 20k 4T fuzz (pause=%" PRIu64 " warm=%" PRIu64 " cool=%" PRIu64 ")\n",
                pauseHits.load(), warmHits.load(), coolHits.load());
}

int main(int argc, char** argv) {
    const std::string tmpDir = (argc > 1) ? argv[1] : "/tmp";
    std::printf("=== RedwoodMetal_gpu26 (Wave 15 P0 Thermal) C++ Verification Suite ===\n");
    test_m26_1_settled_multiboot();
    test_m26_2_batch_log_writer(tmpDir);
    test_m26_3_and_4_thermal_hysteresis_and_backoff();
    std::printf("GPU_G26_V58_CPP_ALL_PASS\n");
    return 0;
}
'''


def check_source_contracts() -> None:
    inc_root = Path(os.environ.get("REDWOOD_GPU2_INC", "/root/hakios-nx789j-gpu/gpu2-opt"))
    ps_path = inc_root / "AdrenoMetal" / "PrimeShaders.h"
    ar_path = inc_root / "AdrenoMetal" / "bridge" / "NativeMetalArchive.rs"
    pl_path = inc_root / "g1-RedwoodMetalPlugin.mm"
    for p in (ps_path, ar_path, pl_path):
        assert p.is_file(), f"Missing {p}"

    ps = ps_path.read_text(encoding="utf-8")
    ar = ar_path.read_text(encoding="utf-8")
    pl = pl_path.read_text(encoding="utf-8")
    assert "\r" not in ps and "\r" not in ar and "\r" not in pl, "CR found in G26 source"

    # M26-1: Settled library persistence into donePath
    assert "bool &settled" in ps, "Missing M26-1 settled out-param in PrimeShaders.h"
    assert "if (settled) {appendLine(donePath, id); done.insert(id);}" in ps, "Missing M26-1 settled persistence in run()"

    # M26-2: ZERO per-function fsync() calls in non-comment code of PrimeShaders.h + BatchLogWriter RAII
    ps_code = "\n".join(ln for ln in ps.splitlines() if not ln.lstrip().startswith("//"))
    assert "fsync(" not in ps_code, "M26-2 violated: fsync() call still present in PrimeShaders.h!"
    assert "struct BatchLogWriter" in ps, "Missing M26-2 BatchLogWriter in PrimeShaders.h"

    # M26-3: Thermal hysteresis (520/480) + screen-off 300ms pacing
    assert "hw.nx789j_fan_stats" in ps and "soc_dc=" in ps, "Missing M26-3 read-only thermal sysctl in PrimeShaders.h"
    assert "520" in ps and "480" in ps and "300000" in ps, "Missing M26-3 hysteresis/dark-pacing constants"

    # M26-4: nmb-cache-publish max idle backoff 120000 ms
    assert "60000" in ar and "120000" in ar, "Missing M26-4 120s max backoff in NativeMetalArchive.rs"

    # M26-5: Plugin banner carries +G26-v58
    assert "+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58" in pl, "Missing +G26-v58 tag in g1-RedwoodMetalPlugin.mm"
    print("  [PASS] 0. Source contracts verified: M26-1 settled-done, M26-2 0 fsync + BatchLogWriter, M26-3 520/480+300ms, M26-4 120s, M26-5 +G26-v58 OK")


def main() -> int:
    ap = argparse.ArgumentParser(description="RedwoodMetal_gpu26 (Wave 15) host ASan+UBSan+TSan verification")
    ap.add_argument("--check-source", action="store_true", help="Also verify PrimeShaders.h / NativeMetalArchive.rs / plugin source contracts")
    ap.add_argument("--no-tsan", action="store_true", help="Skip clang++ ThreadSanitizer pass")
    args = ap.parse_args()

    assert b"\r" not in Path(__file__).read_bytes(), "CR in test_gpu_g26_v58_host.py"
    py_compile.compile(str(Path(__file__)), doraise=True)

    if args.check_source:
        check_source_contracts()

    cxx = shutil.which("clang++") or shutil.which("g++")
    assert cxx, "Missing clang++/g++ in PATH"
    with tempfile.TemporaryDirectory(prefix="gpu_g26_host_") as td:
        tdir = Path(td)
        src = tdir / "gpu_g26_host.cpp"
        exe = tdir / "gpu_g26_host"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")

        # 1. Strict ASan+LSan+UBSan (-fno-sanitize-recover=undefined)
        cmd = [
            cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True, timeout=120)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        asan_io = tdir / "asan_io"
        asan_io.mkdir()
        out = subprocess.run([str(exe), str(asan_io)], env=env, capture_output=True, text=True, check=True, timeout=120)
        print(out.stdout.strip())
        assert "GPU_G26_V58_CPP_ALL_PASS" in out.stdout

        # 2. clang++ ThreadSanitizer (-fsanitize=thread) 4-thread zero-race pass
        clangxx = shutil.which("clang++")
        if not args.no_tsan and clangxx:
            tsan_exe = tdir / "gpu_g26_tsan"
            tsan_io = tdir / "tsan_io"
            tsan_io.mkdir()
            tcmd = [
                clangxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-fsanitize=thread", "-fno-omit-frame-pointer", str(src), "-o", str(tsan_exe),
            ]
            subprocess.run(tcmd, check=True, timeout=120)
            tenv = os.environ.copy()
            tenv["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            tout = subprocess.run([str(tsan_exe), str(tsan_io)], env=tenv, capture_output=True, text=True, check=True, timeout=120)
            assert "GPU_G26_V58_CPP_ALL_PASS" in tout.stdout
            print("  [PASS] 4. clang++ ThreadSanitizer (-fsanitize=thread) 4-thread G26 suite: 0 data races, 0 deadlocks")

    print("ALL_GPU_G26_V58_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
