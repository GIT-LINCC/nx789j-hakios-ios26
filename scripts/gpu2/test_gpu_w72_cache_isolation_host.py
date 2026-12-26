#!/usr/bin/env python3
"""Wave-72 Host Verification Suite:
  P0: Curated core-UI primelist hygiene + RedwoodDiskCacheLRU.h stale runtime-* GC,
      stale pipelines-<pid>.log reap, prime-{done,fn2,refused2,bad} compaction & prime.log rotation.
  P1: Daemon vs HeavyGame VkPipelineCache isolation (M2V_PIPELINE_CACHE_SCOPE=daemon) static & contract checks.

Gates:
  [1/3] Static hygiene (pure LF CR=0, 28-lib primelist bloat audit, build_metal_g65_w72.py kill-switches)
  [2/3] Dual-compiler (clang++ + g++) ASan+UBSan+LSan functional, symlink/path-traversal & edge tests on RedwoodDiskCacheLRU.h
  [3/3] Clang++ 4-thread TSan concurrency stress on concurrent reapStaleRuntimeCaches + pruneDiskCacheLRU
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
PRIMELIST = REPO / "patches/gpu2/nx789j_ios26_g65.primelist"
LRU_H = REPO / "patches/gpu2/RedwoodDiskCacheLRU.h"
BUILD_PY = REPO / "scripts/gpu2/build_metal_g65_w72.py"


def find_cxx_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang++", "g++"):
        sys_cc = Path("/usr/bin") / name
        if os.name == "posix" and sys_cc.is_file() and os.access(sys_cc, os.X_OK):
            found.append(str(sys_cc))
            continue
        p = shutil.which(name)
        if p:
            found.append(p)
    assert found, "No host C++ compiler (clang++/g++) found"
    return found


def compile_and_run_cxx(
    cxx: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w72-{tag}-") as td:
        src = Path(td) / f"{tag}.cpp"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8", newline="\n")
        cmd = [
            cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-I", str(LRU_H.parent),
            *extra_flags, str(src), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode == 0, f"{tag} compile failed ({Path(cxx).name}):\n{proc.stderr}"
        run_cmd = [str(exe)]
        if disable_aslr and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{tag} run failed ({Path(cxx).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"


def gate1_static() -> None:
    for p in (PRIMELIST, LRU_H, BUILD_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        raw.decode("utf-8")

    lines = [l.strip() for l in PRIMELIST.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert 15 <= len(lines) <= 32, f"Expected 15..32 curated primelist entries, got {len(lines)}"
    assert len(lines) == len(set(lines)), "Duplicate entries in primelist"

    required_core = (
        "/System/Library/Frameworks/QuartzCore.framework/default.metallib",
        "/System/Library/PrivateFrameworks/RenderBox.framework/default.metallib",
        "/System/Library/PrivateFrameworks/CoreUI.framework/default.metallib",
        "/System/Library/PrivateFrameworks/IconRendering.framework/default.metallib",
        "/System/Library/Frameworks/CoreImage.framework/default.metallib",
        "/System/Library/Frameworks/ImageIO.framework/default.metallib",
        "/System/Library/PrivateFrameworks/TextInputUI.framework/default.metallib",
        "/System/Library/Frameworks/Metal.framework/MTLECBE.metallib",
    )
    for req in required_core:
        assert req in lines, f"Missing required core desktop metallib: {req}"

    forbidden_bloat = (
        "WatchFacesWallpaperSupport",
        "NanoTimeKit",
        "NanoUniverse",
        "SeymourUI",
        "FitnessUI",
        "MPSNDArray",
        "Espresso",
        "SceneKit",
        "RealityFoundation",
        "SpriteKit",
        "ci_ubershader.metallib",
    )
    joined = "\n".join(lines)
    for bad in forbidden_bloat:
        assert bad not in joined, f"Bloated non-desktop library {bad!r} must not be in g65 primelist"

    bsrc = BUILD_PY.read_text(encoding="utf-8")
    for tok in (
        "M2V_PIPELINE_CACHE_SCOPE",
        "m2v-daemon-pcache=0",
        "gpu-cache-gc=0",
        "reapStaleRuntimeCaches(",
        "blob_prefix_for_scope",
        "g63-b7f25b7df24e",
    ):
        assert tok in bsrc, f"Missing Wave-72 contract {tok!r} in build_metal_g65_w72.py"

    print(f"  [1/3] Static hygiene, {len(lines)}-lib core primelist (0 Watch/Fitness/MPS bloat) & kill-switches PASS")


def gate2_dual_cxx_asan() -> None:
    harness = r"""
#include "RedwoodDiskCacheLRU.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

#include <string>

using namespace redwood;

static void writeFile(const std::string &p, const std::string &data, time_t mtime = 0) {
    FILE *f = fopen(p.c_str(), "wb");
    assert(f != nullptr);
    if (!data.empty()) {
        assert(fwrite(data.data(), 1, data.size(), f) == data.size());
    }
    assert(fclose(f) == 0);
    if (mtime > 0) {
        struct utimbuf ut{mtime, mtime};
        assert(utime(p.c_str(), &ut) == 0);
    }
}

static std::string readFile(const std::string &p) {
    FILE *f = fopen(p.c_str(), "rb");
    assert(f != nullptr);
    std::string out;
    char buf[4096];
    while (size_t n = fread(buf, 1, sizeof(buf), f)) out.append(buf, n);
    fclose(f);
    return out;
}

static bool existsPath(const std::string &p) {
    struct stat st = {};
    return lstat(p.c_str(), &st) == 0;
}

int main() {
    /* 1. Token & filename classifiers */
    assert(isSafeRuntimeOrBuildToken("g63-b7f25b7df24e", 4, 80));
    assert(isSafeRuntimeOrBuildToken("g63-b7f25b7df24e-54c422f062ff3b80", 8, 128));
    assert(!isSafeRuntimeOrBuildToken("", 4, 80));
    assert(!isSafeRuntimeOrBuildToken("../etc", 4, 80));
    assert(!isSafeRuntimeOrBuildToken("a/b/c", 4, 80));
    assert(!isSafeRuntimeOrBuildToken("a..b", 4, 80));

    assert(isNumericPipelineDebugLog("pipelines-1185.log"));
    assert(isNumericPipelineDebugLog("pipelines-0.log"));
    assert(!isNumericPipelineDebugLog("pipelines-ws.log"));
    assert(!isNumericPipelineDebugLog("pipelines-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690"));
    assert(!isNumericPipelineDebugLog("pipelines-daemon-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690"));

    /* 2. Build realistic on-device /tmp/w72_gc_XXXX/m2v layout */
    char tmpl[] = "/tmp/w72_gc_XXXXXX";
    char *rootC = mkdtemp(tmpl);
    assert(rootC != nullptr);
    const std::string base(rootC);
    const std::string m2v = base + "/m2v";
    const std::string victimDir = base + "/outside_victim";
    assert(mkdir(m2v.c_str(), 0755) == 0);
    assert(mkdir(victimDir.c_str(), 0755) == 0);
    writeFile(victimDir + "/precious.txt", "DO_NOT_DELETE");

    const time_t nowSec = 1798300000;
    const time_t oldSec = nowSec - 7200;
    const time_t freshSec = nowSec - 10;

    /* Active runtime-g63 with both game & daemon VkPipelineCache blobs */
    const std::string activeRt = m2v + "/runtime-g63-b7f25b7df24e";
    assert(mkdir(activeRt.c_str(), 0755) == 0);
    assert(mkdir((activeRt + "/g14").c_str(), 0755) == 0);
    const std::string gameBlob = activeRt + "/pipelines-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690";
    const std::string daemonBlob = activeRt + "/pipelines-daemon-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690";
    writeFile(gameBlob, std::string(4096, 'G'), oldSec);
    writeFile(daemonBlob, std::string(1024, 'D'), oldSec);
    writeFile(activeRt + "/g14/shader1", std::string(2048, 'S'), oldSec);

    /* Two dead old runtime-* dirs + one symlink inside dead dir pointing outside (MUST NOT FOLLOW!) */
    const std::string dead1 = m2v + "/runtime-g57-83d5058632df";
    assert(mkdir(dead1.c_str(), 0755) == 0);
    assert(mkdir((dead1 + "/g13").c_str(), 0755) == 0);
    writeFile(dead1 + "/pipelines-0000000000000000000000000000000000000000000000000000000000000000", std::string(16384, 'X'), oldSec);
    writeFile(dead1 + "/g13/oldshader", std::string(4096, 'Y'), oldSec);
    assert(symlink(victimDir.c_str(), (dead1 + "/escape_link").c_str()) == 0);
    struct utimbuf utOld{oldSec, oldSec};
    assert(utime(dead1.c_str(), &utOld) == 0);

    /* A brand-new runtime-* dir (mtime 10s ago < 300s minAge) MUST NOT be reaped yet */
    const std::string freshOther = m2v + "/runtime-g66-fresh123456";
    assert(mkdir(freshOther.c_str(), 0755) == 0);
    writeFile(freshOther + "/state", "fresh", freshSec);
    struct utimbuf utFresh{freshSec, freshSec};
    assert(utime(freshOther.c_str(), &utFresh) == 0);

    /* Stale numeric pipelines-<pid>.log (reaped) vs pipelines-ws.log (preserved) */
    writeFile(m2v + "/pipelines-1185.log", std::string(2048, 'L'), oldSec);
    writeFile(m2v + "/pipelines-ws.log", "keep-ws", oldSec);

    /* Append-only prime-done & prime-fn2 with old + active lines */
    const std::string activeBuild = "g63-b7f25b7df24e-54c422f062ff3b80b60d7f1180b11cf5";
    writeFile(m2v + "/prime-done",
              "/Sys/Old1.metallib\t100\t1\tf8fcb6ab-old-prime2\n"
              "/Sys/QuartzCore.metallib\t200\t1\t" + activeBuild + "-prime2\n"
              "/Sys/Old2.metallib\t300\t1\tg62-old-prime2\n");
    writeFile(m2v + "/prime-refused2",
              "/Sys/Old.metallib\tfn_old\tf8fcb6ab-old-prime2-inputs3\n"
              "/Sys/QC.metallib\tfn_cur\t" + activeBuild + "-prime2-inputs3\n");

    /* Oversized prime.log (>512 KiB) -> rotated cleanly to <=128 KiB */
    std::string bigLog;
    for (int i = 0; i < 8000; ++i) {
        bigLog += "line_" + std::to_string(i) + "_padding_01234567890123456789012345678901234567890123456789\n";
    }
    assert(bigLog.size() > (512u << 10));
    writeFile(m2v + "/prime.log", bigLog, oldSec);

    /* 3. Safety negative tests: invalid root or bad runtime ID must skip cleanly */
    {
        StaleCacheGcOptions badOpt;
        badOpt.activeRuntimeId = "../escape";
        badOpt.allowTestRoot = true;
        assert(reapStaleRuntimeCaches(m2v.c_str(), badOpt).skipped);
        badOpt.activeRuntimeId = "g63-b7f25b7df24e";
        badOpt.allowTestRoot = false;
        assert(reapStaleRuntimeCaches(m2v.c_str(), badOpt).skipped);
    }

    /* 4. Run real GC */
    StaleCacheGcOptions opt;
    opt.activeRuntimeId = "g63-b7f25b7df24e";
    opt.activeBuildId = activeBuild.c_str();
    opt.nowEpochSeconds = nowSec;
    opt.allowTestRoot = true;
    StaleCacheGcStats st = reapStaleRuntimeCaches(m2v.c_str(), opt);

    assert(!st.skipped);
    assert(st.staleRuntimeDirsRemoved == 1);
    assert(st.staleRuntimeFilesRemoved == 2);
    assert(st.staleRuntimeBytesReclaimed == 16384 + 4096);
    assert(st.staleLogsRemoved == 1);
    assert(st.staleLogBytesReclaimed == 2048);
    assert(st.primeFilesCompacted == 2);
    assert(st.primeLinesDropped == 3);
    assert(st.primeLogRotated);

    /* Verify invariants: active runtime, game/daemon blobs, fresh dir, outside victim & ws log ALL intact */
    assert(!existsPath(dead1));
    assert(existsPath(activeRt));
    assert(existsPath(gameBlob));
    assert(existsPath(daemonBlob));
    assert(existsPath(activeRt + "/g14/shader1"));
    assert(existsPath(freshOther));
    assert(existsPath(victimDir + "/precious.txt"));
    assert(readFile(victimDir + "/precious.txt") == "DO_NOT_DELETE");
    assert(!existsPath(m2v + "/pipelines-1185.log"));
    assert(existsPath(m2v + "/pipelines-ws.log"));

    const std::string doneAfter = readFile(m2v + "/prime-done");
    assert(doneAfter == "/Sys/QuartzCore.metallib\t200\t1\t" + activeBuild + "-prime2\n");
    const std::string refAfter = readFile(m2v + "/prime-refused2");
    assert(refAfter == "/Sys/QC.metallib\tfn_cur\t" + activeBuild + "-prime2-inputs3\n");
    struct stat logSt = {};
    assert(stat((m2v + "/prime.log").c_str(), &logSt) == 0 && logSt.st_size > 0 &&
           static_cast<uint64_t>(logSt.st_size) <= (128u << 10));

    /* 5. Verify "-unknown" buildId NEVER wipes prime-done */
    writeFile(m2v + "/prime-done", "/Sys/Keep.metallib\t1\t1\tg63-b7f25b7df24e-abc-prime2\n");
    opt.activeBuildId = "g63-b7f25b7df24e-unknown";
    StaleCacheGcStats st2 = reapStaleRuntimeCaches(m2v.c_str(), opt);
    assert(st2.primeFilesCompacted == 0);
    assert(readFile(m2v + "/prime-done").find("Keep.metallib") != std::string::npos);

    /* Cleanup temp tree */
    uint64_t dummyF = 0, dummyB = 0;
    removeTreeSafeNoFollow(base, 0, 8, dummyF, dummyB);
    printf("W72_ASAN_UBSAN_PASS\n");
    return 0;
}
"""
    for cxx in find_cxx_compilers():
        compile_and_run_cxx(
            cxx,
            harness,
            ["-fsanitize=address,undefined"],
            "W72_ASAN_UBSAN_PASS",
            f"asan-{Path(cxx).name}",
        )
        print(f"  [2/3] {Path(cxx).name} ASan+UBSan+LSan stale-GC + symlink + compaction PASS")


def gate3_tsan_concurrency() -> None:
    tsan_src = r"""
#include "RedwoodDiskCacheLRU.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

using namespace redwood;

static std::string gM2v;

static void *gcWorker(void *arg) {
    const int id = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    for (int i = 0; i < 40; ++i) {
        StaleCacheGcOptions opt;
        opt.activeRuntimeId = "g63-b7f25b7df24e";
        opt.activeBuildId = "g63-b7f25b7df24e-54c422f062ff3b80";
        opt.staleRuntimeMinAgeSeconds = 0;
        opt.staleLogMaxAgeSeconds = 0;
        opt.allowTestRoot = true;
        if ((i + id) % 2 == 0) {
            (void)reapStaleRuntimeCaches(gM2v.c_str(), opt);
        } else {
            DiskCachePruneOptions po;
            po.allowTestRoot = true;
            po.maxBytes = 1ull << 20;
            (void)pruneDiskCacheLRU(gM2v.c_str(), po);
        }
    }
    return nullptr;
}

int main() {
    char tmpl[] = "/tmp/w72_tsan_XXXXXX";
    char *rootC = mkdtemp(tmpl);
    assert(rootC != nullptr);
    gM2v = std::string(rootC) + "/m2v";
    assert(mkdir(gM2v.c_str(), 0755) == 0);
    assert(mkdir((gM2v + "/runtime-g63-b7f25b7df24e").c_str(), 0755) == 0);
    for (int i = 0; i < 6; ++i) {
        const std::string d = gM2v + "/runtime-old-" + std::to_string(i);
        assert(mkdir(d.c_str(), 0755) == 0);
        FILE *f = fopen((d + "/pipelines-0000").c_str(), "wb");
        if (f) { fputs("dead", f); fclose(f); }
    }
    FILE *pf = fopen((gM2v + "/prime-done").c_str(), "wb");
    assert(pf != nullptr);
    fputs("/Sys/Old.metallib\t1\t1\told-build-prime2\n", pf);
    fputs("/Sys/Cur.metallib\t1\t1\tg63-b7f25b7df24e-54c422f062ff3b80-prime2\n", pf);
    fclose(pf);

    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], nullptr, gcWorker, reinterpret_cast<void *>(static_cast<intptr_t>(i))) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }

    struct stat st = {};
    assert(stat((gM2v + "/runtime-g63-b7f25b7df24e").c_str(), &st) == 0);
    uint64_t df = 0, db = 0;
    removeTreeSafeNoFollow(std::string(rootC), 0, 6, df, db);
    printf("W72_TSAN_PASS\n");
    return 0;
}
"""
    compilers = find_cxx_compilers()
    tsan_cc = next((c for c in compilers if "clang" in Path(c).name), compilers[0])
    compile_and_run_cxx(
        tsan_cc,
        tsan_src,
        ["-fsanitize=thread", "-pthread"],
        "W72_TSAN_PASS",
        "tsan",
        disable_aslr=True,
    )
    print(f"  [3/3] {Path(tsan_cc).name} 4-thread TSan concurrency stress (0 data races) PASS")


def main() -> None:
    print("=== Wave-72 P0+P1 GPU System Primelist, Stale Cache GC & Daemon Pipeline-Cache Suite ===")
    gate1_static()
    gate2_dual_cxx_asan()
    gate3_tsan_concurrency()
    print("=== ALL WAVE-72 HOST GATES PASS ===")


if __name__ == "__main__":
    main()
