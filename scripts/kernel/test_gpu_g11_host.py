#!/usr/bin/env python3
"""Host static + ASan/UBSan 8-thread concurrency verification for Phase G11:
  - G1: RedwoodGPU.cpp global async pre-zeroing reclaim pool (pending_zero vs ready_clean,
        <= 128 MiB cap, disjoint lock domains, drain_gen race safety, sysctl stats)
  - G2: RedwoodGPU.cpp GPU_KEPT_SECONDS bumped 60 -> 120
  - F1a: build_metal_g10.py + incremental patch g11-m2v-fetched-att-f1a.patch hygiene
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REDWOOD_GPU = ROOT / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "RedwoodGPU.cpp"
BUILD_G10 = ROOT / "scripts" / "gpu2" / "build_metal_g10.py"
F1A_PATCH = ROOT / "patches" / "gpu2" / "g11-m2v-fetched-att-f1a.patch"


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    s = text.find(start_marker)
    e = text.find(end_marker)
    assert s >= 0 and e > s, f"Missing markers {start_marker!r} .. {end_marker!r}"
    return text[s + len(start_marker) : e]


def check_static_invariants(require_patch: bool) -> str:
    assert REDWOOD_GPU.exists(), f"Missing {REDWOOD_GPU}"
    assert BUILD_G10.exists(), f"Missing {BUILD_G10}"

    raw_gpu = REDWOOD_GPU.read_bytes()
    assert b"\r" not in raw_gpu, "RedwoodGPU.cpp contains CR bytes (must be pure LF)"
    gpu_src = raw_gpu.decode("utf-8")

    raw_g10 = BUILD_G10.read_bytes()
    assert b"\r" not in raw_g10, "build_metal_g10.py contains CR bytes (must be pure LF)"

    # 1. G2: GPU_KEPT_SECONDS == 120
    assert re.search(r"#define\s+GPU_KEPT_SECONDS\s+120\b", gpu_src), "Expected GPU_KEPT_SECONDS == 120"

    # 2. G1: Tunable, constants, retainCount guard, worker, reclaim, stop, sysctls
    for token in (
        'static TUNABLE(uint32_t, gGPUZeroPool, "gpu_zero_pool", 1);',
        "#define GPU_ZPOOL_SLOTS         8u",
        "#define GPU_ZPOOL_MIN_BYTES     (4ull << 20)",
        "#define GPU_ZPOOL_MAX_ITEM      (32ull << 20)",
        "#define GPU_ZPOOL_MAX_BYTES     (128ull << 20)",
        "if (buf->getRetainCount() != 1)",
        'thread_set_thread_name(worker, "redwood-gpu-zpool")',
        "kernel_thread_start_priority(&redwood_gpu_zpool_worker, NULL, 46,",
        "gpuZeroPoolStart();",
        "gpuZeroPoolStop();",
        "kept += gpuZeroPoolDrain(false);",
        "memory = gpuZeroPoolTake(size);",
        "gpuZeroPoolSubmitBatch(&zbatch);",
        "SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_hit,",
        "SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_miss,",
        "SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_zeroed,",
        "SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_stats,",
    ):
        assert token in gpu_src, f"Missing required G1 token in RedwoodGPU.cpp: {token}"

    # 3. Disjoint lock domain audit: NO function may lock both gGPULock and gZeroPoolLock,
    #    and no gZeroPool* locking helper may appear inside a gGPULock critical section.
    lock_blocks = re.findall(
        r"IOLockLock\(gGPULock\)(.*?)IOLockUnlock\(gGPULock\)", gpu_src, flags=re.S
    )
    assert len(lock_blocks) >= 10, f"Unexpectedly few gGPULock blocks: {len(lock_blocks)}"
    for idx, blk in enumerate(lock_blocks):
        for forbidden in (
            "gZeroPoolLock",
            "gpuZeroPoolSubmitBatch(",
            "gpuZeroPoolTake(",
            "gpuZeroPoolDrain(",
            "gpuZeroPoolStop(",
        ):
            assert forbidden not in blk, (
                f"Lock-ordering violation in gGPULock block #{idx}: found {forbidden}"
            )

    # 4. Worker zeroing must run outside gZeroPoolLock
    worker_m = re.search(
        r"redwood_gpu_zpool_worker\(.*?\n\{(.*?)\n\}", gpu_src, flags=re.S
    )
    assert worker_m, "redwood_gpu_zpool_worker not found"
    worker_body = worker_m.group(1)
    assert worker_body.find("IOLockUnlock(gZeroPoolLock)") < worker_body.find("bzero("), (
        "Worker bzero must occur after IOLockUnlock(gZeroPoolLock)"
    )
    assert worker_body.find("redwood_gpu_to_memory(") < worker_body.find(
        "redwood_zpool_commit_clean("
    ), "Worker dc civac must complete before redwood_zpool_commit_clean"

    # 5. Zero floating point in pure C core
    core_c = extract_between(
        gpu_src, "/* BEGIN REDWOOD_ZPOOL_CORE */", "/* END REDWOOD_ZPOOL_CORE */"
    )
    for bad_fp in ("float", "double", "__int128"):
        assert bad_fp not in core_c, f"Forbidden type {bad_fp} in REDWOOD_ZPOOL_CORE"

    # 6. F1a patch checks (if present or required)
    if F1A_PATCH.exists() or require_patch:
        assert F1A_PATCH.exists(), f"Missing exported F1a patch: {F1A_PATCH}"
        raw_p = F1A_PATCH.read_bytes()
        assert b"\r" not in raw_p, "g11-m2v-fetched-att-f1a.patch contains CR bytes"
        p_txt = raw_p.decode("utf-8")
        assert "tests/pass.rs" not in p_txt, "F1a patch must NOT modify upstream tests/pass.rs"
        assert "tests/fetch.rs" not in p_txt, "F1a patch must NOT modify upstream tests/fetch.rs"
        for tok in (
            "lenient_resolve_attachment_reads_permitted",
            "VUID-VkRenderingAttachmentInfo-imageView-10780",
            "LAST_FETCHED_ATTACHMENT_DIAG",
            "fetched_diag=0x",
        ):
            assert tok in p_txt, f"Missing F1a patch marker: {tok}"
        print(f"  [STATIC] F1a patch verified ({len(raw_p):,} B, CR=0, upstream pass/fetch untouched)")

    print(
        f"  [STATIC] RedwoodGPU.cpp verified ({len(lock_blocks)} gGPULock blocks disjoint from gZeroPoolLock, "
        "GPU_KEPT_SECONDS=120, cap=128MiB, retainCount==1 guard, 4 sysctls)"
    )
    return core_c


C_HARNESS_TEMPLATE = r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Verbatim kernel core extracted from RedwoodGPU.cpp */
__CORE_CODE__

/* ---- Mock buffer for real payload zero-leak & lifecycle verification ---- */
#define MOCK_PAYLOAD_BYTES 4096u

struct mock_buf {
    uint64_t size;          /* simulated GPU buffer size (4..32 MiB) */
    uint32_t state;         /* 0=DIRTY, 1=CLEAN, 0xDEAD=FREED */
    uint8_t  payload[MOCK_PAYLOAD_BYTES];
};

static _Atomic int64_t g_live_allocs = 0;
static _Atomic int64_t g_double_frees = 0;
static _Atomic int64_t g_dirty_leaks = 0;
static _Atomic uint64_t g_max_total_bytes = 0;

static struct mock_buf *mock_alloc(uint64_t sim_size, uint8_t poison) {
    struct mock_buf *b = (struct mock_buf *)malloc(sizeof(*b));
    assert(b != NULL);
    b->size = sim_size;
    b->state = 0;
    memset(b->payload, poison ? poison : 0xA5, sizeof(b->payload));
    atomic_fetch_add(&g_live_allocs, 1);
    return b;
}

static void mock_free(struct mock_buf *b) {
    assert(b != NULL);
    if (b->state == 0xDEADu) {
        atomic_fetch_add(&g_double_frees, 1);
        abort();
    }
    b->state = 0xDEADu;
    free(b);
    atomic_fetch_sub(&g_live_allocs, 1);
}

static void track_peak_bytes(const struct redwood_zpool_core *c) {
    uint64_t tot = redwood_zpool_total_bytes(c);
    assert(tot <= GPU_ZPOOL_MAX_BYTES);
    uint64_t prev = atomic_load(&g_max_total_bytes);
    while (tot > prev && !atomic_compare_exchange_weak(&g_max_total_bytes, &prev, tot)) {}
}

/* ---- Deterministic Unit Tests ---- */
static void test_unit_invariants(void) {
    struct redwood_zpool_core c;
    memset(&c, 0, sizeof(c));

    /* Size bounds & page alignment */
    assert(!redwood_zpool_size_ok(0));
    assert(!redwood_zpool_size_ok(4096));
    assert(!redwood_zpool_size_ok((4ull << 20) - 4096));
    assert(!redwood_zpool_size_ok((4ull << 20) + 1));
    assert(!redwood_zpool_size_ok((32ull << 20) + 4096));
    assert(redwood_zpool_size_ok(4ull << 20));
    assert(redwood_zpool_size_ok(16ull << 20));
    assert(redwood_zpool_size_ok(32ull << 20));

    /* Disabled gate refuses enqueue & take without polluting miss count */
    struct mock_buf *b0 = mock_alloc(32ull << 20, 0x11);
    assert(!redwood_zpool_enqueue_pending(&c, b0, b0->size, false));
    assert(redwood_zpool_take_clean(&c, 32ull << 20, false) == NULL);
    assert(c.pool_miss == 0 && c.enqueued == 0);
    mock_free(b0);

    /* Hard 128 MiB cap: 4 x 32 MiB accepted, 5th rejected */
    struct mock_buf *bs[5];
    for (int i = 0; i < 5; i++) {
        bs[i] = mock_alloc(32ull << 20, (uint8_t)(0x20 + i));
    }
    for (int i = 0; i < 4; i++) {
        assert(redwood_zpool_enqueue_pending(&c, bs[i], bs[i]->size, true));
    }
    assert(redwood_zpool_total_bytes(&c) == GPU_ZPOOL_MAX_BYTES);
    assert(!redwood_zpool_enqueue_pending(&c, bs[4], bs[4]->size, true));
    assert(c.dropped_full == 1);
    mock_free(bs[4]);

    /* Strict two-queue isolation: take_clean MUST miss while all 4 are still in pending[] */
    assert(redwood_zpool_take_clean(&c, 32ull << 20, true) == NULL);
    assert(c.pool_miss == 1 && c.pool_hit == 0);

    /* Pop item #0 into worker in_flight: total bytes STILL 128 MiB so new 32 MiB enqueue is rejected */
    struct redwood_zpool_item it;
    uint64_t gen0 = 0;
    assert(redwood_zpool_pop_pending(&c, &it, &gen0));
    assert(it.handle == bs[0]);
    assert(c.pending_bytes == (96ull << 20) && c.in_flight_bytes == (32ull << 20));
    assert(redwood_zpool_total_bytes(&c) == GPU_ZPOOL_MAX_BYTES);
    struct mock_buf *extra = mock_alloc(32ull << 20, 0x77);
    assert(!redwood_zpool_enqueue_pending(&c, extra, extra->size, true));
    mock_free(extra);

    /* Worker zeroes item #0 and commits to ready[] */
    memset(bs[0]->payload, 0, sizeof(bs[0]->payload));
    bs[0]->state = 1;
    assert(redwood_zpool_commit_clean(&c, it.handle, it.size, gen0, true, true));
    assert(c.in_flight_bytes == 0 && c.ready_count == 1 && c.async_zeroed == 1);

    /* Wrong size misses, exact 32 MiB hits and returns clean bs[0] */
    assert(redwood_zpool_take_clean(&c, 16ull << 20, true) == NULL);
    struct mock_buf *got = (struct mock_buf *)redwood_zpool_take_clean(&c, 32ull << 20, true);
    assert(got == bs[0] && got->state == 1);
    for (size_t k = 0; k < sizeof(got->payload); k++) assert(got->payload[k] == 0);
    mock_free(got);

    /* Worker failure (zeroed_ok=false) MUST NOT enter ready[] */
    uint64_t gen1 = 0;
    assert(redwood_zpool_pop_pending(&c, &it, &gen1));
    assert(!redwood_zpool_commit_clean(&c, it.handle, it.size, gen1, false, true));
    assert(c.in_flight_bytes == 0 && c.ready_count == 0);
    mock_free((struct mock_buf *)it.handle);

    /* drain_gen race: pop item #2, then drain() runs before commit -> commit MUST return false */
    uint64_t gen2 = 0;
    assert(redwood_zpool_pop_pending(&c, &it, &gen2));
    struct redwood_zpool_item drained[2 * GPU_ZPOOL_SLOTS];
    uint64_t freed_bytes = 0;
    uint32_t dn = redwood_zpool_drain(&c, drained, 2 * GPU_ZPOOL_SLOTS, false, &freed_bytes);
    assert(dn == 1 && freed_bytes == (32ull << 20)); /* bs[3] drained */
    for (uint32_t i = 0; i < dn; i++) mock_free((struct mock_buf *)drained[i].handle);
    /* Now worker finishes bs[2] with stale gen2 -> must be rejected! */
    assert(!redwood_zpool_commit_clean(&c, it.handle, it.size, gen2, true, true));
    assert(c.ready_count == 0 && c.in_flight_bytes == 0);
    mock_free((struct mock_buf *)it.handle);

    /* Shutdown rejects subsequent enqueues & takes */
    dn = redwood_zpool_drain(&c, drained, 2 * GPU_ZPOOL_SLOTS, true, &freed_bytes);
    assert(dn == 0 && c.shutdown);
    struct mock_buf *b_post = mock_alloc(16ull << 20, 0x33);
    assert(!redwood_zpool_enqueue_pending(&c, b_post, b_post->size, true));
    assert(redwood_zpool_take_clean(&c, 16ull << 20, true) == NULL);
    mock_free(b_post);

    assert(atomic_load(&g_live_allocs) == 0);
    printf("  [UNIT] all deterministic two-queue / cap / drain_gen / shutdown checks PASS\n");
}

/* ---- 8-Thread Concurrency Stress (100,000+ ops under ASan + UBSan) ---- */
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;
static struct redwood_zpool_core g_core;
static _Atomic bool g_stop_producers = false;
static _Atomic uint64_t g_total_ops = 0;

static const uint64_t kSizes[3] = { 4ull << 20, 16ull << 20, 32ull << 20 };

static void *worker_fn(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mu);
    while (!g_core.shutdown) {
        struct redwood_zpool_item it;
        uint64_t gen = 0;
        if (!redwood_zpool_pop_pending(&g_core, &it, &gen)) {
            pthread_cond_wait(&g_cv, &g_mu);
            continue;
        }
        track_peak_bytes(&g_core);
        pthread_mutex_unlock(&g_mu);

        /* Simulate background zeroing + dc civac outside lock */
        struct mock_buf *b = (struct mock_buf *)it.handle;
        memset(b->payload, 0, sizeof(b->payload));
        b->state = 1;

        pthread_mutex_lock(&g_mu);
        bool kept = redwood_zpool_commit_clean(&g_core, it.handle, it.size, gen, true, true);
        track_peak_bytes(&g_core);
        pthread_mutex_unlock(&g_mu);

        if (!kept) {
            mock_free(b);
        }
        pthread_mutex_lock(&g_mu);
    }
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

static void *producer_fn(void *arg) {
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    uint32_t rng = 0x9E3779B9u ^ (tid * 2654435761u);
    for (int iter = 0; iter < 14000; iter++) {
        rng = rng * 1664525u + 1013904223u;
        uint64_t sz = kSizes[rng % 3u];
        struct mock_buf *b = mock_alloc(sz, (uint8_t)(0x40u + (tid & 0x1Fu) + (rng & 0x3Fu)));
        pthread_mutex_lock(&g_mu);
        bool ok = redwood_zpool_enqueue_pending(&g_core, b, sz, true);
        track_peak_bytes(&g_core);
        if (ok) {
            pthread_cond_signal(&g_cv);
        }
        pthread_mutex_unlock(&g_mu);
        if (!ok) {
            mock_free(b);
        }
        atomic_fetch_add(&g_total_ops, 1);
    }
    return NULL;
}

static void *consumer_fn(void *arg) {
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    uint32_t rng = 0x85EBCA6Bu ^ (tid * 2246822519u);
    for (int iter = 0; iter < 18000; iter++) {
        rng = rng * 1664525u + 1013904223u;
        uint64_t sz = kSizes[rng % 3u];
        pthread_mutex_lock(&g_mu);
        struct mock_buf *b = (struct mock_buf *)redwood_zpool_take_clean(&g_core, sz, true);
        track_peak_bytes(&g_core);
        pthread_mutex_unlock(&g_mu);
        if (b != NULL) {
            /* Cross-process information-leak assertion: EVERY byte MUST be 0x00 and state == CLEAN */
            if (b->state != 1 || b->size != sz) {
                atomic_fetch_add(&g_dirty_leaks, 1);
            }
            for (size_t k = 0; k < sizeof(b->payload); k++) {
                if (b->payload[k] != 0) {
                    atomic_fetch_add(&g_dirty_leaks, 1);
                    break;
                }
            }
            /* Dirty the buffer like a real GPU client and either re-enqueue or free */
            memset(b->payload, (uint8_t)(0xB0u + tid), sizeof(b->payload));
            b->state = 0;
            if ((rng & 1u) != 0) {
                pthread_mutex_lock(&g_mu);
                bool ok = redwood_zpool_enqueue_pending(&g_core, b, sz, true);
                track_peak_bytes(&g_core);
                if (ok) pthread_cond_signal(&g_cv);
                pthread_mutex_unlock(&g_mu);
                if (!ok) mock_free(b);
            } else {
                mock_free(b);
            }
        }
        atomic_fetch_add(&g_total_ops, 1);
    }
    return NULL;
}

static void *reclaimer_fn(void *arg) {
    (void)arg;
    for (int iter = 0; iter < 4000; iter++) {
        struct redwood_zpool_item drained[2 * GPU_ZPOOL_SLOTS];
        uint64_t bytes = 0;
        pthread_mutex_lock(&g_mu);
        uint32_t n = redwood_zpool_drain(&g_core, drained, 2 * GPU_ZPOOL_SLOTS, false, &bytes);
        track_peak_bytes(&g_core);
        pthread_mutex_unlock(&g_mu);
        for (uint32_t i = 0; i < n; i++) {
            mock_free((struct mock_buf *)drained[i].handle);
        }
        atomic_fetch_add(&g_total_ops, 1);
        if (atomic_load(&g_stop_producers)) {
            break;
        }
        sched_yield();
    }
    return NULL;
}

static void test_multithread_stress(void) {
    memset(&g_core, 0, sizeof(g_core));
    atomic_store(&g_stop_producers, false);
    atomic_store(&g_total_ops, 0);
    atomic_store(&g_max_total_bytes, 0);

    pthread_t worker, prod[3], cons[3], recl;
    assert(pthread_create(&worker, NULL, worker_fn, NULL) == 0);
    for (int i = 0; i < 3; i++) {
        assert(pthread_create(&prod[i], NULL, producer_fn, (void *)(uintptr_t)(i + 1)) == 0);
        assert(pthread_create(&cons[i], NULL, consumer_fn, (void *)(uintptr_t)(i + 11)) == 0);
    }
    assert(pthread_create(&recl, NULL, reclaimer_fn, NULL) == 0);

    for (int i = 0; i < 3; i++) {
        pthread_join(prod[i], NULL);
        pthread_join(cons[i], NULL);
    }
    atomic_store(&g_stop_producers, true);
    pthread_join(recl, NULL);

    /* Graceful shutdown drain + join worker */
    struct redwood_zpool_item drained[2 * GPU_ZPOOL_SLOTS];
    uint64_t bytes = 0;
    pthread_mutex_lock(&g_mu);
    uint32_t n = redwood_zpool_drain(&g_core, drained, 2 * GPU_ZPOOL_SLOTS, true, &bytes);
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    for (uint32_t i = 0; i < n; i++) {
        mock_free((struct mock_buf *)drained[i].handle);
    }
    pthread_join(worker, NULL);

    assert(g_core.pending_count == 0 && g_core.pending_bytes == 0);
    assert(g_core.ready_count == 0 && g_core.ready_bytes == 0);
    assert(g_core.in_flight_bytes == 0);
    assert(atomic_load(&g_dirty_leaks) == 0);
    assert(atomic_load(&g_double_frees) == 0);
    assert(atomic_load(&g_live_allocs) == 0);
    assert(atomic_load(&g_max_total_bytes) <= GPU_ZPOOL_MAX_BYTES);
    assert(g_core.pool_hit > 0);
    assert(g_core.async_zeroed > 0);
    assert(g_core.drained > 0);

    printf(
        "  [STRESS 8-THREAD] ops=%llu hit=%llu miss=%llu zeroed=%llu enq=%llu drop=%llu drain=%llu "
        "peak=%lluMB dirty_leaks=0 double_free=0 live_allocs=0 PASS\n",
        (unsigned long long)atomic_load(&g_total_ops),
        (unsigned long long)g_core.pool_hit,
        (unsigned long long)g_core.pool_miss,
        (unsigned long long)g_core.async_zeroed,
        (unsigned long long)g_core.enqueued,
        (unsigned long long)g_core.dropped_full,
        (unsigned long long)g_core.drained,
        (unsigned long long)(atomic_load(&g_max_total_bytes) >> 20)
    );
}

int main(void) {
    test_unit_invariants();
    test_multithread_stress();
    printf("REDWOOD_GPU_G11_ASAN_STRESS_ALL_PASS\n");
    return 0;
}
"""


def run_asan_stress(core_c: str) -> None:
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "Need clang or gcc for ASan+UBSan stress harness"
    src = C_HARNESS_TEMPLATE.replace("__CORE_CODE__", core_c)
    with tempfile.TemporaryDirectory(prefix="gpu_g11_host_") as td:
        c_file = Path(td) / "zpool_stress.c"
        bin_file = Path(td) / "zpool_stress"
        c_file.write_text(src, encoding="utf-8", newline="\n")
        cmd = [
            cc,
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-pthread",
            str(c_file),
            "-o",
            str(bin_file),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
            sys.exit(r.returncode)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        r2 = subprocess.run([str(bin_file)], env=env, capture_output=True, text=True)
        print(r2.stdout, end="")
        if r2.stderr:
            print(r2.stderr, file=sys.stderr, end="")
        if r2.returncode != 0:
            sys.exit(r2.returncode)
        assert "REDWOOD_GPU_G11_ASAN_STRESS_ALL_PASS" in r2.stdout


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--static-only", action="store_true")
    ap.add_argument("--require-patch", action="store_true")
    args = ap.parse_args()

    print("=== Phase G11 Host Verification (G1 Async Zero-Pool + G2 + F1a) ===")
    core_c = check_static_invariants(require_patch=args.require_patch)
    if not args.static_only:
        run_asan_stress(core_c)
    print("TEST_GPU_G11_HOST_ALL_PASS")


if __name__ == "__main__":
    main()
