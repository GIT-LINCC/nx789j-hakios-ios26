#!/usr/bin/env python3
"""Wave-74 Host Verification Suite:
  Root-cause regression tests for AAA 3D game shader/pipeline cache retention:
    1. Active m2v generation dirs (g0/, g19/, g20/) are NEVER touched by pruneDiskCacheLRU()
       even under extreme cap pressure, preventing silent races with cache.rs state.bytes accounting.
    2. effectiveSharedShaderCacheCapMB() enforces a consistent >=2048 MiB floor (1024 MiB/gen)
       for Daemon/AppMedium/Primer opening the global shared cache root, preventing both 32/48 MiB
       rollover wipes AND 384 MiB/gen self-thrashing on ~690 MiB AAA working sets (WuWa v4.0.12).
    3. effectivePipelineCacheBoundMB() gives 1024 MiB to HeavyGame / unisolated shared writers and
       128 MiB to isolated "daemon" / "app" scopes, with validated explicit override handling.
    4. effectiveSharedDiskLruCapMB() enforces 3072 MiB shared-root floor while preserving sandbox caps.

Gates:
  [1/3] Static hygiene (pure LF CR=0, Runtime ID g63-b7f25b7df24e preserved, Wave-74 contracts)
  [2/3] Dual-compiler (clang++ + g++) ASan+UBSan+LSan functional, edge-case & active-gN immunity tests
  [3/3] Clang++ 4-thread TSan concurrency stress verifying zero active-gN loss & zero data races
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
LRU_H = REPO / "patches/gpu2/RedwoodDiskCacheLRU.h"
BUILD_PY = REPO / "scripts/gpu2/build_metal_g66_w74.py"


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
    with tempfile.TemporaryDirectory(prefix=f"w74-{tag}-") as td:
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
    for p in (LRU_H, BUILD_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        raw.decode("utf-8")

    hsrc = LRU_H.read_text(encoding="utf-8")
    for tok in (
        "kSharedShaderCacheFloorMB = 2048",
        "kSharedDiskLruFloorMB = 3072",
        "kHeavyGamePipelineCacheBoundMB = 1024",
        "isGlobalSharedRedwoodCachePath(",
        "effectiveSharedShaderCacheCapMB(",
        "effectivePipelineCacheBoundMB(",
        "effectiveSharedDiskLruCapMB(",
        "if (isM2vGenerationDir(leaf)) {\n                continue;",
    ):
        assert tok in hsrc, f"Missing Wave-74 policy/protection {tok!r} in RedwoodDiskCacheLRU.h"

    bsrc = BUILD_PY.read_text(encoding="utf-8")
    for tok in (
        "M2V_PIPELINE_CACHE_BOUND_MB",
        "resolve_pipeline_cache_bound",
        "default_pipeline_cache_bound",
        'setenv("M2V_PIPELINE_CACHE_SCOPE", "app", 0)',
        "effectiveSharedShaderCacheCapMB(",
        "effectivePipelineCacheBoundMB(",
        "effectiveSharedDiskLruCapMB(",
        "m2v-pcache-bound-mb=",
        "patch_air_metadata_rs_w74",
        "patch_air_abi_module_rs_w74",
        "patch_air_texture_rs_w74",
        "patch_air_abi_mod_rs_w74",
        "/Data/globalgamemanagers",
        "/UE4CommandLine.txt",
        "g63-b7f25b7df24e",
    ):
        assert tok in bsrc, f"Missing Wave-74 contract {tok!r} in build_metal_g66_w74.py"

    print("  [1/3] Static hygiene, Runtime ID lock & Wave-74 policy contracts PASS")


def gate2_dual_cxx_asan() -> None:
    harness = r"""
#include "RedwoodDiskCacheLRU.h"

#include <assert.h>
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

static bool existsPath(const std::string &p) {
    struct stat st = {};
    return lstat(p.c_str(), &st) == 0;
}

int main() {
    const char *sharedM2v = "/private/var/mobile/Library/Caches/RedwoodMetal/m2v";
    const char *sharedRoot = "/private/var/mobile/Library/Caches/RedwoodMetal";
    const char *lookalike = "/private/var/mobile/Library/Caches/RedwoodMetalEvil/m2v";
    const char *sandboxM2v = "/private/var/mobile/Containers/Data/Application/UUID/Library/Caches/RedwoodMetal/m2v";

    /* 1. Shared path boundary matcher */
    assert(isGlobalSharedRedwoodCachePath(sharedRoot));
    assert(isGlobalSharedRedwoodCachePath(sharedM2v));
    assert(!isGlobalSharedRedwoodCachePath(lookalike));
    assert(!isGlobalSharedRedwoodCachePath(sandboxM2v));
    assert(!isGlobalSharedRedwoodCachePath(nullptr));
    assert(!isGlobalSharedRedwoodCachePath(""));

    /* 2. Cross-process M2V_SHADER_CACHE_MB alignment:
     *    Daemon (64), AppMedium (96), HeavyGame (2048) ALL get >=2048 (1024 MiB/gen) on shared root;
     *    private sandbox dirs preserve exact tier caps; explicit boot-arg always wins. */
    assert(effectiveSharedShaderCacheCapMB(sharedM2v, 64, false) == 2048);
    assert(effectiveSharedShaderCacheCapMB(sharedM2v, 96, false) == 2048);
    assert(effectiveSharedShaderCacheCapMB(sharedM2v, 768, false) == 2048);
    assert(effectiveSharedShaderCacheCapMB(sharedM2v, 2048, false) == 2048);
    assert(effectiveSharedShaderCacheCapMB(sharedM2v, 3072, false) == 3072);
    assert(effectiveSharedShaderCacheCapMB(sharedM2v, 128, true) == 128);
    assert(effectiveSharedShaderCacheCapMB(sandboxM2v, 64, false) == 64);
    assert(effectiveSharedShaderCacheCapMB(sandboxM2v, 96, false) == 96);
    assert(effectiveSharedShaderCacheCapMB(sandboxM2v, 2048, false) == 2048);

    /* 3. VkPipelineCache bound policy:
     *    - HeavyGame (default scope) -> 1024 MiB (both shared and sandbox)
     *    - Unisolated shared writer (m2v-daemon-pcache=0 -> scope=nullptr) -> 1024 MiB
     *    - Isolated daemon / app scopes -> 128 MiB
     *    - Valid explicit override [32..2048] wins; invalid 0/16/4096 ignored. */
    assert(effectivePipelineCacheBoundMB(sharedM2v, nullptr, true, 0) == 1024);
    assert(effectivePipelineCacheBoundMB(sandboxM2v, nullptr, true, 0) == 1024);
    assert(effectivePipelineCacheBoundMB(sharedM2v, nullptr, false, 0) == 1024);
    assert(effectivePipelineCacheBoundMB(sharedM2v, "", false, 0) == 1024);
    assert(effectivePipelineCacheBoundMB(sharedM2v, "daemon", false, 0) == 128);
    assert(effectivePipelineCacheBoundMB(sharedM2v, "app", false, 0) == 128);
    assert(effectivePipelineCacheBoundMB(sandboxM2v, nullptr, false, 0) == 128);
    assert(effectivePipelineCacheBoundMB(sharedM2v, "daemon", false, 256) == 256);
    assert(effectivePipelineCacheBoundMB(sharedM2v, nullptr, true, 1536) == 1536);
    assert(effectivePipelineCacheBoundMB(sharedM2v, nullptr, true, 16) == 1024);
    assert(effectivePipelineCacheBoundMB(sharedM2v, nullptr, true, 4096) == 1024);

    /* 4. Shared disk-LRU floor = 3072 MiB */
    assert(effectiveSharedDiskLruCapMB(sharedM2v, 192, false) == 3072);
    assert(effectiveSharedDiskLruCapMB(sharedM2v, 384, false) == 3072);
    assert(effectiveSharedDiskLruCapMB(sharedM2v, 2048, false) == 3072);
    assert(effectiveSharedDiskLruCapMB(sharedM2v, 4096, false) == 4096);
    assert(effectiveSharedDiskLruCapMB(sharedM2v, 512, true) == 512);
    assert(effectiveSharedDiskLruCapMB(sandboxM2v, 192, false) == 192);

    /* 5. Active gN generation immunity under extreme pruneDiskCacheLRU() pressure!
     *    Even if maxBytes is tiny (4 KiB), pruneDiskCacheLRU MUST NOT evict ANY file inside
     *    g19/ or g20/, nor pipelines-*, pipelines-daemon-*, pipelines-app-*, while STILL evicting
     *    stale junk files and expired *.tmp orphans outside gN/. */
    char tmpl[] = "/tmp/w74_lru_gn_XXXXXX";
    char *rootC = mkdtemp(tmpl);
    assert(rootC != nullptr);
    const std::string base(rootC);
    const std::string m2v = base + "/m2v";
    const std::string rt = m2v + "/runtime-g63-b7f25b7df24e";
    assert(mkdir(m2v.c_str(), 0755) == 0);
    assert(mkdir(rt.c_str(), 0755) == 0);
    assert(mkdir((rt + "/g19").c_str(), 0755) == 0);
    assert(mkdir((rt + "/g19/translations").c_str(), 0755) == 0);
    assert(mkdir((rt + "/g19/renders").c_str(), 0755) == 0);
    assert(mkdir((rt + "/g20").c_str(), 0755) == 0);
    assert(mkdir((rt + "/g20/translations").c_str(), 0755) == 0);
    assert(mkdir((m2v + "/misc").c_str(), 0755) == 0);

    const time_t nowSec = 1798315000;
    const time_t oldSec = nowSec - 7200;

    const std::string g19Trans = rt + "/g19/translations/aaaa1111";
    const std::string g19Render = rt + "/g19/renders/bbbb2222";
    const std::string g20Trans = rt + "/g20/translations/cccc3333";
    const std::string pGame = rt + "/pipelines-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690";
    const std::string pDaemon = rt + "/pipelines-daemon-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690";
    const std::string pApp = rt + "/pipelines-app-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690";
    const std::string junk = m2v + "/misc/evictable_junk.bin";
    const std::string orphanTmp = rt + "/pipelines-dead.999.0.tmp";

    writeFile(g19Trans, std::string(32768, 'T'), oldSec);
    writeFile(g19Render, std::string(32768, 'R'), oldSec);
    writeFile(g20Trans, std::string(16384, 'U'), oldSec);
    writeFile(pGame, std::string(65536, 'G'), oldSec);
    writeFile(pDaemon, std::string(8192, 'D'), oldSec);
    writeFile(pApp, std::string(8192, 'A'), oldSec);
    writeFile(rt + "/state", std::string(40, 'S'), oldSec);
    writeFile(junk, std::string(16384, 'J'), oldSec);
    writeFile(orphanTmp, std::string(4096, 'O'), oldSec);

    DiskCachePruneOptions po;
    po.maxBytes = 4096;
    po.targetBytes = 2048;
    po.minAgeSeconds = 60;
    po.orphanTmpMaxAgeSeconds = 3600;
    po.nowEpochSeconds = nowSec;
    po.allowTestRoot = true;

    const DiskCachePruneStats ps = pruneDiskCacheLRU(m2v.c_str(), po);
    assert(!ps.skipped);
    assert(ps.triggered);
    assert(ps.orphanTmpsRemoved == 1);
    assert(ps.evictedFiles == 1);

    /* ALL active g19/g20 shader translations & all 3 pipeline cache scopes MUST survive! */
    assert(existsPath(g19Trans));
    assert(existsPath(g19Render));
    assert(existsPath(g20Trans));
    assert(existsPath(pGame));
    assert(existsPath(pDaemon));
    assert(existsPath(pApp));
    assert(existsPath(rt + "/state"));
    /* Stale junk and orphan tmp MUST be cleaned */
    assert(!existsPath(junk));
    assert(!existsPath(orphanTmp));

    uint64_t df = 0, db = 0;
    removeTreeSafeNoFollow(base, 0, 8, df, db);
    printf("W74_ASAN_UBSAN_PASS\n");
    return 0;
}
"""
    for cxx in find_cxx_compilers():
        compile_and_run_cxx(
            cxx,
            harness,
            ["-fsanitize=address,undefined"],
            "W74_ASAN_UBSAN_PASS",
            f"asan-{Path(cxx).name}",
        )
        print(f"  [2/3] {Path(cxx).name} ASan+UBSan+LSan shared-budget & gN-immunity PASS")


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

static void *worker(void *arg) {
    const int id = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    for (int i = 0; i < 40; ++i) {
        if ((i + id) % 2 == 0) {
            StaleCacheGcOptions opt;
            opt.activeRuntimeId = "g63-b7f25b7df24e";
            opt.activeBuildId = "g63-b7f25b7df24e-54c422f062ff3b80";
            opt.staleRuntimeMinAgeSeconds = 0;
            opt.staleLogMaxAgeSeconds = 0;
            opt.allowTestRoot = true;
            (void)reapStaleRuntimeCaches(gM2v.c_str(), opt);
        } else {
            DiskCachePruneOptions po;
            po.allowTestRoot = true;
            po.maxBytes = 1024;
            po.targetBytes = 512;
            po.minAgeSeconds = 0;
            (void)pruneDiskCacheLRU(gM2v.c_str(), po);
        }
    }
    return nullptr;
}

int main() {
    char tmpl[] = "/tmp/w74_tsan_XXXXXX";
    char *rootC = mkdtemp(tmpl);
    assert(rootC != nullptr);
    gM2v = std::string(rootC) + "/m2v";
    const std::string rt = gM2v + "/runtime-g63-b7f25b7df24e";
    assert(mkdir(gM2v.c_str(), 0755) == 0);
    assert(mkdir(rt.c_str(), 0755) == 0);
    assert(mkdir((rt + "/g19").c_str(), 0755) == 0);
    assert(mkdir((rt + "/g19/translations").c_str(), 0755) == 0);
    const std::string precious = rt + "/g19/translations/keep_me";
    FILE *f = fopen(precious.c_str(), "wb");
    assert(f != nullptr);
    for (int i = 0; i < 512; ++i) fputs("SHADER_DATA_", f);
    fclose(f);

    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], nullptr, worker, reinterpret_cast<void *>(static_cast<intptr_t>(i))) == 0);
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);

    struct stat st = {};
    assert(lstat(precious.c_str(), &st) == 0 && st.st_size > 0);
    uint64_t df = 0, db = 0;
    removeTreeSafeNoFollow(std::string(rootC), 0, 8, df, db);
    printf("W74_TSAN_PASS\n");
    return 0;
}
"""
    compilers = find_cxx_compilers()
    tsan_cc = next((c for c in compilers if "clang" in Path(c).name), compilers[0])
    compile_and_run_cxx(
        tsan_cc,
        tsan_src,
        ["-fsanitize=thread", "-pthread"],
        "W74_TSAN_PASS",
        "tsan",
        disable_aslr=True,
    )
    print(f"  [3/3] {Path(tsan_cc).name} 4-thread TSan concurrent LRU+GC gN-preservation (0 races) PASS")


def main() -> None:
    print("=== Wave-74 AAA 3D Game Shader/Pipeline Cache Retention Suite ===")
    gate1_static()
    gate2_dual_cxx_asan()
    gate3_tsan_concurrency()
    print("=== ALL WAVE-74 HOST GATES PASS ===")


if __name__ == "__main__":
    main()
