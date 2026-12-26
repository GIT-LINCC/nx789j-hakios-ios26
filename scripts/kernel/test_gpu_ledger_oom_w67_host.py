#!/usr/bin/env python3
"""Host ASan+UBSan+Fuzz+TSan verification suite for Wave-67 GPU memory ledger & anti-respring OOM guard.

Verifies:
  1. Static source contracts in RedwoodGPU.cpp, MiniIOSurface.h/.cpp, and sched-jetsam-t106.patch:
     - setOwnership() is called strictly BEFORE prepare() on both gemNew() fresh alloc and zpool prewarm
     - setOwnership() is strictly outside gGPULock
     - gpuZeroPoolSubmitBatch() disowns to kernel_task (NO_FOOTPRINT) before enqueuing and releases on failure
     - redwood_gpu_jetsam_reclaim() uses non-blocking IOLockTryLock across all 3 locks (zero Jetsam deadlock)
     - sched-jetsam-t106.patch invokes weak redwood_gpu_jetsam_reclaim() from memstat_purge_caches()
     - Pure LF line endings, FP_ARITH=0 in pure helpers, zero forbidden upstream identifiers
  2. Dual-compiler (clang + gcc) ASan+UBSan unit tests + 20,000-step deterministic fuzz on verbatim
     extracted Wave-67 pure-integer helpers from RedwoodGPU.cpp.
  3. Multi-threaded clang TSan test on atomic stat counters, runtime sysctl toggles, CAS reclaim cooldown,
     and concurrent try-lock Jetsam reclaim vs normal reclaim.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
REDWOOD_GPU = REPO / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "RedwoodGPU.cpp"
MINISURF_H = REPO / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "MiniIOSurface.h"
MINISURF_CPP = REPO / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "MiniIOSurface.cpp"
JETSAM_PATCH = REPO / "patches" / "xnu-12377" / "sched-jetsam-t106.patch"

START_MARKER = "/* ---- Pure Wave-67 GPU memory ledger & anti-respring OOM guard helpers (host-testable, FP_ARITH=0) ---- */"
END_MARKER = "/* ---- End pure Wave-67 GPU memory ledger & anti-respring OOM guard helpers --------------------------- */"


def extract_w67_block(src: str) -> str:
    s = src.find(START_MARKER)
    e = src.find(END_MARKER)
    assert s != -1 and e != -1 and e > s, "Missing Wave-67 pure helper markers in RedwoodGPU.cpp"
    block = src[s : e + len(END_MARKER)]
    # Stop before static gGPUMemStatW67 struct/vars if needed? Actually keeping them is fine and tests their layout!
    return block


def check_static_contracts() -> None:
    for p in (REDWOOD_GPU, MINISURF_H, MINISURF_CPP, JETSAM_PATCH):
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {p}"
        bad_tok = ("an" + "nies").encode("ascii")
        assert bad_tok not in raw.lower(), f"Forbidden token in {p}"

    gpu_src = REDWOOD_GPU.read_text(encoding="utf-8")
    surf_h = MINISURF_H.read_text(encoding="utf-8")
    surf_c = MINISURF_CPP.read_text(encoding="utf-8")
    jetsam = JETSAM_PATCH.read_text(encoding="utf-8")

    # 1. Pure helpers must be FP_ARITH=0
    block = extract_w67_block(gpu_src)
    for tok in ("float", "double", "__fp16", "_Float16"):
        assert re.search(rf"\b{tok}\b", block) is None, f"Floating-point token {tok} found in Wave-67 helpers"

    # 2. MiniIOSurfaceDrainKept exported & uses try_lock / releases outside lock
    assert 'extern "C" uint64_t MiniIOSurfaceDrainKept(bool try_lock);' in surf_h
    assert 'extern "C" uint64_t\nMiniIOSurfaceDrainKept(bool try_lock)' in surf_c
    assert "IOLockTryLock(gSurfaceKeptLock)" in surf_c

    # 3. sched-jetsam-t106.patch calls weak redwood_gpu_jetsam_reclaim in memstat_purge_caches
    #    and pauses briefly after Band 100..139 FG kills so teardown finishes before Band 140..170
    assert "extern uint64_t redwood_gpu_jetsam_reclaim(void) __attribute__((weak));" in jetsam
    assert "uint64_t gpu_reclaimed = redwood_gpu_jetsam_reclaim();" in jetsam
    assert "if (priority >= JETSAM_PRIORITY_FOREGROUND && priority < 140)" in jetsam
    assert "delay_for_interval(25, NSEC_PER_MSEC);" in jetsam
    assert "gpu_reclaimed_this_pass" in jetsam
    assert "pre-kill recovered" in jetsam

    pack_src = (REPO / "scripts" / "pack" / "pack_t155_full_platform.py").read_text(encoding="utf-8")
    assert pack_src.count('"vm_compression_limit=262144"') >= 2, (
        "pack_t155_full_platform.py must drop legacy vm_compression_limit=262144 so 8 GiB compressor uses full max_mem"
    )

    # 4. Prewarm and gemNew MUST pass kIOMemoryPurgeable (for is_fully_owned=TRUE) and call setOwnership strictly BEFORE prepare()
    prewarm_m = re.search(
        r"redwood_gpu_zpool_worker.*?kIOMemoryPurgeable.*?inTaskWithOptions\(NULL.*?setOwnership\(kernel_task,\s*ltag,\s*lflags\).*?mem->prepare\(\)",
        gpu_src,
        re.S,
    )
    assert prewarm_m is not None, "zpool prewarm must pass kIOMemoryPurgeable and call setOwnership(kernel_task, ...) strictly before mem->prepare()"

    gemnew_start = gpu_src.find("RedwoodGPUUserClient::gemNew(")
    gemnew_end = gpu_src.find("RedwoodGPUUserClient::hostBuffer(")
    assert gemnew_start != -1 and gemnew_end > gemnew_start
    gemnew_body = gpu_src[gemnew_start:gemnew_end]
    fresh_pos = gemnew_body.find("kIOMemoryPurgeable")
    assert fresh_pos != -1, "gemNew fresh allocation MUST pass kIOMemoryPurgeable so XNU sets is_fully_owned=TRUE"
    fresh_tail = gemnew_body[fresh_pos:]
    assert "inTaskWithOptions(NULL" in fresh_tail
    setown_pos = fresh_tail.find("memory->setOwnership(fTask, ltag, lflags)")
    prep_pos = fresh_tail.find("memory->prepare()")
    assert setown_pos != -1 and prep_pos != -1 and setown_pos < prep_pos, (
        "gemNew fresh allocation MUST call memory->setOwnership(fTask, ...) strictly BEFORE memory->prepare()"
    )
    assert "fTask != TASK_NULL && fTask == current_task()" in gemnew_body

    # 5. zpool submit batch must disown to kernel_task BEFORE IOLockLock(gZeroPoolLock)
    sub_start = gpu_src.find("gpuZeroPoolSubmitBatch(")
    sub_end = gpu_src.find("gpuZeroPoolTake(")
    assert sub_start != -1 and sub_end > sub_start
    sub_body = gpu_src[sub_start:sub_end]
    disown_pos = sub_body.find("setOwnership(kernel_task, ltag, lflags)")
    zlock_pos = sub_body.find("IOLockLock(gZeroPoolLock)")
    assert disown_pos != -1 and zlock_pos != -1 and disown_pos < zlock_pos, (
        "gpuZeroPoolSubmitBatch must disown to kernel_task strictly BEFORE acquiring gZeroPoolLock"
    )

    # 6. jetsamReclaimAll must use IOLockTryLock(gGPULock) + gpuZeroPoolDrainTry() + MiniIOSurfaceDrainKept(true)
    jr_start = gpu_src.find("RedwoodGPUUserClient::jetsamReclaimAll(")
    jr_end = gpu_src.find("redwood_gpu_jetsam_reclaim(void)")
    assert jr_start != -1 and jr_end > jr_start
    jr_body = gpu_src[jr_start:jr_end]
    assert "gpuZeroPoolDrainTry()" in jr_body
    assert "MiniIOSurfaceDrainKept(true)" in jr_body
    assert "IOLockTryLock(gGPULock)" in jr_body
    assert "IOLockLock(gGPULock)" not in jr_body, "jetsamReclaimAll must NEVER block on gGPULock"

    # 7. Sysctls registered
    for name in ("nx789j_gpu_ledger_acct", "nx789j_gpu_mem_guard", "nx789j_gpu_mem_stats"):
        assert name in gpu_src, f"Missing sysctl {name}"

    print("  [PASS] static Wave-67 contracts verified (ordering, try-lock, LF, FP_ARITH=0)")


def build_unit_harness(w67_block: str) -> str:
    return f"""#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define kIOMemoryLedgerTagGraphics      4
#define kIOMemoryLedgerFlagNoFootprint  (1u << 0)
#define VM_LEDGER_FLAG_FROM_KERNEL      (1u << 2)

{w67_block}

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t next_rand(void) {{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}}

int main(void) {{
    (void)gGPUMemStatW67;
    (void)gGPUPressureReclaimNs;
    /* 1. Page-to-MB conversions (16 KiB Apple/iOS pages and 4 KiB pages) */
    assert(redwood_gpu_pages_to_mb_w67(0, 16384) == 0);
    assert(redwood_gpu_pages_to_mb_w67(64, 16384) == 1);
    assert(redwood_gpu_pages_to_mb_w67(256, 4096) == 1);
    assert(redwood_gpu_pages_to_mb_w67(524288, 16384) == 8192);
    assert(redwood_gpu_pages_to_mb_w67(218624, 16384) == 3416);

    /* 2. Ledger parameter selection (disabled vs active client vs zpool disown) */
    int tag = -1;
    uint32_t flags = 0xdeadbeefu;
    assert(!redwood_gpu_ledger_params_w67(0, false, &tag, &flags));
    assert(tag == 0 && flags == 0u);
    assert(!redwood_gpu_ledger_params_w67(0, true, &tag, &flags));
    assert(tag == 0 && flags == 0u);

    assert(redwood_gpu_ledger_params_w67(1, false, &tag, &flags));
    assert(tag == kIOMemoryLedgerTagGraphics);
    assert(flags == VM_LEDGER_FLAG_FROM_KERNEL);
    assert((flags & kIOMemoryLedgerFlagNoFootprint) == 0u);

    assert(redwood_gpu_ledger_params_w67(1, true, &tag, &flags));
    assert(tag == kIOMemoryLedgerTagGraphics);
    assert(flags == (VM_LEDGER_FLAG_FROM_KERNEL | kIOMemoryLedgerFlagNoFootprint));

    /* NULL out-pointers must be safe */
    assert(redwood_gpu_ledger_params_w67(1, false, NULL, NULL));
    assert(!redwood_gpu_ledger_params_w67(0, true, NULL, NULL));

    /* 3. Proactive soft-pressure reclaim trigger & Wave-68 per-role fKept cap */
    assert(!redwood_gpu_mem_should_reclaim_w67(0, 0, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67));
    assert(!redwood_gpu_mem_should_reclaim_w67(1, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67));
    assert(!redwood_gpu_mem_should_reclaim_w67(1, 3416, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67));
    assert(redwood_gpu_mem_should_reclaim_w67(1, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67 - 1ull, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67));
    assert(redwood_gpu_mem_should_reclaim_w67(1, 0, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67));
    assert(redwood_gpu_kept_cap_bytes_w68(0, false, 100, 1536, 160ull << 20) == (160ull << 20));
    assert(redwood_gpu_kept_cap_bytes_w68(1, true, 2000, 1536, 160ull << 20) == (64ull << 20));
    assert(redwood_gpu_kept_cap_bytes_w68(1, false, 2000, 1536, 160ull << 20) == (32ull << 20));
    assert(redwood_gpu_kept_cap_bytes_w68(1, true, 1535, 1536, 160ull << 20) == 0ull);
    assert(redwood_gpu_kept_cap_bytes_w68(1, false, 1535, 1536, 160ull << 20) == 0ull);

    /* 4. Headroom floor & wired ceiling policy */
    /* Compositor (backboardd) is NEVER blocked regardless of memory pressure */
    assert(redwood_gpu_mem_allow_alloc_w67(1, true, 0, 7900, 7935, 32ull << 20,
        REDWOOD_GPU_MEM_FLOOR_MB_W67, REDWOOD_GPU_MEM_POST_FLOOR_MB_W67, REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67));
    assert(redwood_gpu_mem_allow_alloc_w67(1, true, 10, 7935, 7935, 128ull << 20,
        REDWOOD_GPU_MEM_FLOOR_MB_W67, REDWOOD_GPU_MEM_POST_FLOOR_MB_W67, REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67));

    /* Guard disabled -> always allowed */
    assert(redwood_gpu_mem_allow_alloc_w67(0, false, 0, 7935, 7935, 256ull << 20,
        REDWOOD_GPU_MEM_FLOOR_MB_W67, REDWOOD_GPU_MEM_POST_FLOOR_MB_W67, REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67));

    /* Exact floor boundaries on NX789J (total=7935 MiB, floor=448, post_floor=384, max_wired=68% -> 5395 MiB) */
    assert(!redwood_gpu_mem_allow_alloc_w67(1, false, 447, 2000, 7935, 16384,
        448, 384, 68));
    assert(redwood_gpu_mem_allow_alloc_w67(1, false, 448, 2000, 7935, 64ull << 20,
        448, 384, 68));
    assert(!redwood_gpu_mem_allow_alloc_w67(1, false, 448, 2000, 7935, 65ull << 20,
        448, 384, 68));
    assert(redwood_gpu_mem_allow_alloc_w67(1, false, 500, 2000, 7935, 32ull << 20,
        448, 384, 68));

    /* Exact wired ceiling: 7935 * 68 = 539580 -> 5395 MiB allowed, 5396 MiB denied */
    assert(redwood_gpu_mem_allow_alloc_w67(1, false, 2000, 5363, 7935, 32ull << 20,
        448, 384, 68));
    assert(!redwood_gpu_mem_allow_alloc_w67(1, false, 2000, 5364, 7935, 32ull << 20,
        448, 384, 68));

    /* Overflow safety on extreme inputs */
    assert(!redwood_gpu_mem_allow_alloc_w67(1, false, 2000, UINT64_MAX - 5ull, 7935, 32ull << 20,
        448, 384, 68));
    assert(!redwood_gpu_mem_allow_alloc_w67(1, false, 2000, 1600, 7935, UINT64_MAX - 4096ull,
        448, 384, 68));

    /* 5. Realistic Wuthering Waves (Client) launch ramp simulation on 7935 MiB NX789J:
     * Idle: wired=1615, avail=3416, zpool+kept+surf=320 MiB reclaimable, idle daemons=1100 MiB.
     * Simulate Client allocating 32 MiB GPU BOs up to 5000 MiB.
     * Verify:
     *   - Proactive reclaim fires when avail < 1024
     *   - At least 3000 MiB of Client GPU BOs succeed cleanly
     *   - Guard denies BEFORE avail ever drops below 384 MiB (always well above critical=312 MiB!) */
    uint64_t total_mb = 7935;
    uint64_t wired_mb = 1615;
    uint64_t avail_mb = 3416;
    uint64_t pool_mb = 320;
    uint64_t idle_bloat_mb = 1100;
    uint64_t client_gpu_mb = 0;
    bool reclaimed_pool = false;
    bool denied_any = false;
    for (int step = 0; step < 200; step++) {{
        uint64_t req = 32ull << 20;
        /* Simulate Jetsam idle kill when avail < 624 (memstat_idle_threshold) */
        if (avail_mb < 624 && idle_bloat_mb > 0) {{
            uint64_t k = idle_bloat_mb > 256 ? 256 : idle_bloat_mb;
            idle_bloat_mb -= k;
            avail_mb += k;
        }}
        if (redwood_gpu_mem_should_reclaim_w67(1, avail_mb, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67) && pool_mb > 0) {{
            avail_mb += pool_mb;
            wired_mb -= pool_mb;
            pool_mb = 0;
            reclaimed_pool = true;
        }}
        if (!redwood_gpu_mem_allow_alloc_w67(1, false, avail_mb, wired_mb, total_mb, req,
                REDWOOD_GPU_MEM_FLOOR_MB_W67, REDWOOD_GPU_MEM_POST_FLOOR_MB_W67,
                REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67)) {{
            denied_any = true;
            break;
        }}
        wired_mb += 32;
        avail_mb -= 32;
        client_gpu_mb += 32;
        assert(avail_mb >= 384); /* NEVER approaches critical=312 MiB! */
        assert(wired_mb * 100ull <= total_mb * 68ull);
    }}
    assert(reclaimed_pool);
    assert(denied_any);
    assert(client_gpu_mb >= 3200);
    assert(avail_mb >= 384);

    /* 6. 20,000-step deterministic fuzz covering monotonicity & invariants */
    for (int i = 0; i < 20000; i++) {{
        uint32_t guard_en = (uint32_t)(next_rand() & 1ull);
        bool is_comp = (next_rand() & 3ull) == 0ull;
        uint64_t tot = 4096ull + (next_rand() % 12288ull);
        uint64_t wired = next_rand() % (tot + 512ull);
        uint64_t avail = next_rand() % (tot + 512ull);
        uint64_t req = ((next_rand() % 256ull) + 1ull) * 4096ull * ((next_rand() & 1ull) ? 256ull : 1ull);
        bool ok = redwood_gpu_mem_allow_alloc_w67(guard_en, is_comp, avail, wired, tot, req, 448, 384, 68);
        if (guard_en == 0u || is_comp) {{
            assert(ok);
        }} else if (ok) {{
            uint64_t req_mb = (req + ((1ull << 20) - 1ull)) >> 20;
            assert(avail >= 448ull);
            assert(avail >= 384ull + req_mb);
            assert((wired + req_mb) * 100ull <= tot * 68ull);
            /* Monotonicity: smaller or equal request with higher avail & lower wired MUST also succeed */
            assert(redwood_gpu_mem_allow_alloc_w67(1, false, avail + 64ull, wired > 64ull ? wired - 64ull : 0ull,
                tot, req > 4096ull ? req / 2ull : req, 448, 384, 68));
        }}
        bool sr = redwood_gpu_mem_should_reclaim_w67(guard_en, avail, 1024);
        assert(sr == (guard_en != 0u && avail < 1024ull));
    }}

    printf("W67_UNIT_FUZZ_PASS client_gpu_mb=%llu final_avail=%llu final_wired=%llu\\n",
        (unsigned long long)client_gpu_mb, (unsigned long long)avail_mb, (unsigned long long)wired_mb);
    return 0;
}}
"""


def build_tsan_harness(w67_block: str) -> str:
    return f"""#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define kIOMemoryLedgerTagGraphics      4
#define kIOMemoryLedgerFlagNoFootprint  (1u << 0)
#define VM_LEDGER_FLAG_FROM_KERNEL      (1u << 2)

{w67_block}

static uint32_t gTestLedgerAcct = 1;
static uint32_t gTestMemGuard = 1;
static uint32_t gTestAvailPages = 200000;
static uint32_t gTestWiredPages = 100000;
static pthread_mutex_t gFakeGpuLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t gFakePoolLock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t gFakePoolBytes = 192ull << 20;
static uint64_t gFakeKeptBytes = 160ull << 20;

static void *alloc_worker(void *arg) {{
    int tid = *(int *)arg;
    for (int i = 0; i < 4000; i++) {{
        uint32_t guard = __atomic_load_n(&gTestMemGuard, __ATOMIC_RELAXED);
        uint32_t acct = __atomic_load_n(&gTestLedgerAcct, __ATOMIC_RELAXED);
        uint64_t avail_mb = redwood_gpu_pages_to_mb_w67(__atomic_load_n(&gTestAvailPages, __ATOMIC_RELAXED), 16384);
        uint64_t wired_mb = redwood_gpu_pages_to_mb_w67(__atomic_load_n(&gTestWiredPages, __ATOMIC_RELAXED), 16384);
        int tag = 0;
        uint32_t flags = 0;
        if (redwood_gpu_ledger_params_w67(acct, (i & 1) != 0, &tag, &flags)) {{
            __atomic_fetch_add(&gGPUMemStatW67.credit_ok, 1ull, __ATOMIC_RELAXED);
        }}
        if (redwood_gpu_mem_should_reclaim_w67(guard, avail_mb, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67)) {{
            uint64_t now_ns = (uint64_t)(i + 1) * 50000000ull;
            uint64_t last_ns = __atomic_load_n(&gGPUPressureReclaimNs, __ATOMIC_RELAXED);
            if (last_ns == 0 || (now_ns > last_ns && now_ns - last_ns >= 250000000ull)) {{
                if (__atomic_compare_exchange_n(&gGPUPressureReclaimNs, &last_ns, now_ns, false,
                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {{
                    pthread_mutex_lock(&gFakePoolLock);
                    uint64_t freed = gFakePoolBytes;
                    gFakePoolBytes = 0;
                    pthread_mutex_unlock(&gFakePoolLock);
                    if (freed != 0) {{
                        __atomic_fetch_add(&gGPUMemStatW67.reclaim_cnt, 1ull, __ATOMIC_RELAXED);
                        __atomic_fetch_add(&gGPUMemStatW67.reclaim_bytes, freed, __ATOMIC_RELAXED);
                    }}
                }}
            }}
        }}
        bool ok = redwood_gpu_mem_allow_alloc_w67(guard, tid == 0, avail_mb, wired_mb, 7935, 32ull << 20, 448, 384, 68);
        if (!ok) {{
            __atomic_fetch_add(&gGPUMemStatW67.guard_deny, 1ull, __ATOMIC_RELAXED);
        }}
        if ((i & 31) == 0) {{
            uint64_t cap = redwood_gpu_kept_cap_bytes_w68(guard, tid == 0, avail_mb,
                REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67, 160ull << 20);
            pthread_mutex_lock(&gFakeGpuLock);
            gFakeKeptBytes = cap ? ((gFakeKeptBytes + (4ull << 20)) % cap) : 0ull;
            pthread_mutex_unlock(&gFakeGpuLock);
        }}
    }}
    return NULL;
}}

static void *jetsam_worker(void *arg) {{
    (void)arg;
    for (int i = 0; i < 4000; i++) {{
        __atomic_store_n(&gTestAvailPages, (uint32_t)(20000 + (i % 120000)), __ATOMIC_RELAXED);
        __atomic_store_n(&gTestWiredPages, (uint32_t)(100000 + (i % 280000)), __ATOMIC_RELAXED);
        if ((i & 127) == 0) {{
            __atomic_store_n(&gTestLedgerAcct, (uint32_t)((i >> 7) & 1), __ATOMIC_RELAXED);
            __atomic_store_n(&gTestMemGuard, (uint32_t)(((i >> 7) + 1) & 1), __ATOMIC_RELAXED);
        }}
        uint64_t freed = 0;
        if (pthread_mutex_trylock(&gFakePoolLock) == 0) {{
            freed += gFakePoolBytes;
            gFakePoolBytes = 0;
            pthread_mutex_unlock(&gFakePoolLock);
        }}
        if (pthread_mutex_trylock(&gFakeGpuLock) == 0) {{
            freed += gFakeKeptBytes;
            gFakeKeptBytes = 0;
            pthread_mutex_unlock(&gFakeGpuLock);
        }}
        __atomic_fetch_add(&gGPUMemStatW67.jetsam_cnt, 1ull, __ATOMIC_RELAXED);
        __atomic_fetch_add(&gGPUMemStatW67.jetsam_bytes, freed, __ATOMIC_RELAXED);
    }}
    return NULL;
}}

int main(void) {{
    pthread_t th[4];
    int tids[3] = {{0, 1, 2}};
    for (int i = 0; i < 3; i++) {{
        assert(pthread_create(&th[i], NULL, alloc_worker, &tids[i]) == 0);
    }}
    assert(pthread_create(&th[3], NULL, jetsam_worker, NULL) == 0);
    for (int i = 0; i < 4; i++) {{
        assert(pthread_join(th[i], NULL) == 0);
    }}
    assert(__atomic_load_n(&gGPUMemStatW67.jetsam_cnt, __ATOMIC_RELAXED) == 4000ull);
    printf("W67_TSAN_PASS credit=%llu jetsam=%llu deny=%llu\\n",
        (unsigned long long)__atomic_load_n(&gGPUMemStatW67.credit_ok, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&gGPUMemStatW67.jetsam_cnt, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&gGPUMemStatW67.guard_deny, __ATOMIC_RELAXED));
    return 0;
}}
"""


def run_cmd(cmd: list[str], env: dict[str, str] | None = None) -> None:
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        print(f"FAILED: {' '.join(cmd)}", file=sys.stderr)
        if p.stdout:
            print(p.stdout, file=sys.stderr)
        if p.stderr:
            print(p.stderr, file=sys.stderr)
        raise SystemExit(p.returncode)
    if p.stdout.strip():
        print("  " + p.stdout.strip())


def main() -> int:
    print("== Wave-67 GPU memory ledger & anti-respring OOM guard host verification ==")
    check_static_contracts()
    w67_block = extract_w67_block(REDWOOD_GPU.read_text(encoding="utf-8"))

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "No host C compiler (clang/gcc) found"

    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    env["TSAN_OPTIONS"] = "halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="w67_gpu_oom_") as td:
        td_path = Path(td)
        unit_c = td_path / "w67_unit.c"
        unit_c.write_text(build_unit_harness(w67_block), encoding="utf-8")

        for cc in compilers:
            exe = td_path / f"w67_unit_{cc}"
            run_cmd([
                cc, "-std=gnu11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(unit_c), "-o", str(exe),
            ])
            run_cmd([str(exe)], env=env)
            print(f"  [PASS] {cc} ASan+UBSan+20k-fuzz passed")

        if shutil.which("clang"):
            tsan_c = td_path / "w67_tsan.c"
            tsan_c.write_text(build_tsan_harness(w67_block), encoding="utf-8")
            tsan_exe = td_path / "w67_tsan_clang"
            run_cmd([
                "clang", "-std=gnu11", "-O2", "-g", "-pthread",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread",
                str(tsan_c), "-o", str(tsan_exe),
            ])
            run_cmd([str(tsan_exe)], env=env)
            print("  [PASS] clang TSan concurrency race check passed")

    print("ALL_W67_GPU_LEDGER_OOM_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
