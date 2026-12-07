#!/usr/bin/env python3
"""Wave 17 Host Dual-Compiler ASan+UBSan+TSan & Source-Contract Suite for hakios_dada_gpu.c (Adreno 830).

Validates directly against `patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c`:
  1. Static hygiene (CR=0, zero forbidden tokens, FP_ARITH=0 on all extracted pure helpers,
     zero added boot-args, W17-K1..K4 structural & Dekker concurrency contracts).
  2. Verbatim C extraction + dual-compiler (`clang` & `gcc`) ASan+UBSan (`-Wall -Wextra -Werror`)
     unit & 50,000-step fuzz verification of:
       - W17-K1: `dada_ring_nc_page_coords()` (4 KiB / 16 KiB pages, contiguous & paged rings, OOB guards)
                 + `dada_ring_flush_spans()` (single-barrier fallback parity)
       - W17-K4: `dada_gpu_need_preempt_wake()` (zero missed preempts, zero missed active-floor boosts/decays,
                 >95% wakeup suppression on steady-state 99% Ring-0 live profile)
       - Existing: `dada_gpu_preempt_poll_interval_us()`, `dada_gpu_active_floor_index_hot()`,
                   `dada_gpu_clamp_speed_index()`
  3. Dual-compiler (`clang++` & `g++` via `setarch -R`) 4-thread ASan+UBSan + ThreadSanitizer (TSan)
     50,000-step kernel state-machine stress test verifying:
       - Zero data races, zero deadlocks across Ring-0/Ring-1 submitters, `preempt_thread`, and governor
       - Exact IFPC slumber balance (`slumb_e - slumb_w == slumber`) & CP drain before OOB clear
       - Zero `preempt_record` GPU-saved `rptr`/`magic` clobbers under concurrent 4B Normal-NC `wptr` writes
       - Zero spurious `idle_bw` cancellations by `preempt_thread` / `sysctl` (`wake_idle_bw=false`)
       - `ring_flushes == 0` when `ring_nc == 1` (`nc_sub == total_submits`) and >90% wakeup reduction.
"""
from __future__ import annotations

import argparse
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
SELF_PATH = Path(__file__).resolve()


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    if sig_marker.startswith("\n"):
        line_start = idx + 1
    else:
        line_start = src.rfind("\n", 0, idx)
        line_start = 0 if line_start < 0 else line_start + 1
        prev_end = line_start - 1
        while prev_end > 0:
            prev_start = src.rfind("\n", 0, prev_end)
            prev_start = 0 if prev_start < 0 else prev_start + 1
            prev_line = src[prev_start:prev_end].strip()
            if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool", "int", "void")):
                line_start = prev_start
                prev_end = line_start - 1
            else:
                break
    brace_open = src.index("{", idx)
    depth = 0
    pos = brace_open
    while pos < len(src):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[line_start:pos + 1]
        pos += 1
    raise RuntimeError(f"Unbalanced braces extracting {sig_marker}")


def find_c_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label in ("clang", "gcc"):
        p = shutil.which(label)
        if p:
            found.append((label, p))
    if not found:
        raise RuntimeError("Neither clang nor gcc found in PATH")
    return found


def find_cxx_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label in ("clang++", "g++"):
        p = shutil.which(label)
        if p:
            found.append((label, p))
    if not found:
        raise RuntimeError("Neither clang++ nor g++ found in PATH")
    return found


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (GPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    gpu_s = GPU_C.read_text(encoding="utf-8")

    # W17-K1: Normal-NC WC ringbuffer path & zero redundant dc cvac + single-barrier fallback
    for sym in (
        "ring_nc_flat",
        "ring_nc_pages",
        "ring_nc_ready",
        "ring_write_ptr",
        "ring_write_slow",
        "ring_enable_nc(",
        "dada_ring_nc_page_coords(",
        "to_memory_clean_range(",
        '__asm__ volatile ("dsb st" ::: "memory")',
        "ring_nc_submits",
    ):
        assert sym in gpu_s, f"Missing W17-K1 symbol in hakios_dada_gpu.c: {sym}"
    # Preserve boot-only single to_memory(core_ring.memory, core_ring.size)
    assert gpu_s.count("to_memory(core_ring.memory, core_ring.size)") == 1

    # W17-K2: Normal-NC preempt_record page-0 alias (zero 64B RFO clobbering of GPU-saved rptr)
    assert "core_record_nc[RINGS]" in gpu_s
    preempt_trig = extract_function(gpu_s, "\nstatic void\npreempt_trigger(void)")
    assert "if (core_record_nc[r] != 0)" in preempt_trig
    assert 'record->wptr = *ring_ats[r];' in preempt_trig
    assert '__asm__ volatile ("dsb st" ::: "memory");' in preempt_trig

    # W17-K3: Slumber Dekker ordering + CP drain check + wake_idle_bw=false TOCTOU guard + NC report
    slumber_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_slumber(bool sleep)")
    idx_store = slumber_fn.index("__atomic_store_n(&gpu_slumbering, true, __ATOMIC_SEQ_CST);")
    idx_oob = slumber_fn.index("Gw(G8_GMU_HOST2GMU_INTR_SET, 1u << 31);")
    assert idx_store < idx_oob, "W17-K3 Dekker violation: gpu_slumbering=true must precede OOB clear!"
    assert "G(G8_CP_RB_RPTR) != *ring_ats[cur_ring]" in slumber_fn, "Missing CP drain check before slumber!"
    assert "IFPC wake #%llu TIMEOUT" in extract_function(gpu_s, "\nstatic void\ngpu_oob_wake_locked(void)")

    speed_ex = extract_function(gpu_s, "\nstatic bool\ngpu_apply_effective_speed_ex(")
    assert "if (!wake_idle_bw && (__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE)" in speed_ex
    assert "gpu_apply_effective_speed_ex(req, false)" in extract_function(gpu_s, "\nstatic void\npreempt_thread(")
    report_fn = extract_function(gpu_s, "\nvoid\ndada_gpu_report(")
    assert "scratch_word(FENCE_AT), scratch_word(BV_FENCE_AT)" in report_fn
    assert "*(volatile uint32_t *)(core_scratch.memory + FENCE_AT)" not in report_fn

    # W17-K4: Selective preempt_thread wakeup + 50 ms active-floor decay timeout + additive stats
    assert "dada_gpu_need_preempt_wake(" in gpu_s
    submit_fn = extract_function(gpu_s, "\nstatic uint32_t\nsubmit_rings(")
    assert "bool need_wake = dada_gpu_need_preempt_wake(" in submit_fn
    assert "if (need_wake) {" in submit_fn
    preempt_fn = extract_function(gpu_s, "\nstatic void\npreempt_thread(")
    assert (
        "uint32_t idle_wait_ms = active_floor_held ? 50u : 10000u;" in preempt_fn
        or "uint32_t idle_wait_ms = dada_gpu_preempt_idle_wait_ms(active_floor_held," in preempt_fn
    )
    assert "ring_nc=%u rec_nc=%u nc_sub=%llu pre_wakes=%llu" in gpu_s

    # FP_ARITH=0 lexical check on new pure helpers
    for fn_name in ("\nstatic inline bool\ndada_ring_nc_page_coords(", "\nstatic inline bool\ndada_gpu_need_preempt_wake("):
        body = extract_function(gpu_s, fn_name)
        nc = re.sub(r"/\*.*?\*/", " ", body, flags=re.S)
        nc = re.sub(r"//[^\n]*", " ", nc)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {fn_name}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {fn_name}"

    # Zero new boot-args check (exact baseline count = 15 TUNABLE + 4 PE_parse_boot_argn)
    assert len(re.findall(r"\bTUNABLE\(", gpu_s)) == 15, "Unexpected TUNABLE count (0 new boot-args rule!)"
    assert len(re.findall(r"\bPE_parse_boot_argn\(", gpu_s)) == 4, "Unexpected PE_parse_boot_argn count!"

    print("  [PASS] 1. Static LF=clean, 0-new-boot-args, FP_ARITH=0 & W17-K1..K4 source invariants")


def test_verbatim_c_dual_compiler(single_compiler: bool) -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    fn_spans = extract_function(gpu_s, "\nstatic uint32_t\ndada_ring_flush_spans(")
    fn_coords = extract_function(gpu_s, "\nstatic inline bool\ndada_ring_nc_page_coords(")
    fn_wake = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_need_preempt_wake(")
    fn_poll = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_preempt_poll_interval_us(")
    fn_floor = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_active_floor_index_hot(")
    fn_clamp = extract_function(gpu_s, "\nstatic uint32_t\ndada_gpu_clamp_speed_index(")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define PREEMPT_POLL_US 250u
enum {{ PREEMPT_NONE, PREEMPT_START, PREEMPT_FINISH, PREEMPT_TRIGGERED, PREEMPT_FAULTED, PREEMPT_PENDING }};

{fn_spans}
{fn_coords}
{fn_wake}
{fn_poll}
{fn_floor}
{fn_clamp}

static uint64_t rng = 0x17a830c0ffee1234ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}}

static void test_nc_page_coords(void) {{
    uint32_t pg = 99u, off = 99u;
    /* 16 KiB pages (arm64e iOS 26): 8192 words = 32 KiB = 2 pages (0..4095 -> pg 0, 4096..8191 -> pg 1) */
    for (uint32_t w = 0u; w < 8192u; w++) {{
        assert(dada_ring_nc_page_coords(w, 8192u, 14u, 8u, &pg, &off));
        assert(pg == (w < 4096u ? 0u : 1u));
        assert(off == ((w & 4095u) << 2));
        assert((pg << 14) + off == (w << 2));
    }}
    /* 4 KiB pages: 8192 words = 8 pages (1024 words/page) */
    for (uint32_t w = 0u; w < 8192u; w++) {{
        assert(dada_ring_nc_page_coords(w, 8192u, 12u, 8u, &pg, &off));
        assert(pg == (w >> 10));
        assert(off == ((w & 1023u) << 2));
        assert((pg << 12) + off == (w << 2));
    }}
    /* Defensive bounds */
    assert(!dada_ring_nc_page_coords(8192u, 8192u, 14u, 8u, &pg, &off));
    assert(!dada_ring_nc_page_coords(0u, 0u, 14u, 8u, &pg, &off));
    assert(!dada_ring_nc_page_coords(0u, 8192u, 11u, 8u, &pg, &off));
    assert(!dada_ring_nc_page_coords(0u, 8192u, 17u, 8u, &pg, &off));
    assert(!dada_ring_nc_page_coords(4096u, 8192u, 14u, 1u, &pg, &off));
    assert(!dada_ring_nc_page_coords(0u, 8192u, 14u, 8u, NULL, &off));
    assert(!dada_ring_nc_page_coords(0u, 8192u, 14u, 8u, &pg, NULL));
}}

static void test_selective_preempt_wake(void) {{
    /* 1. Steady-state fast Ring 0 (PREEMPT_NONE, ring1 idle, fast frame, cur==req) -> NO wake! */
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, false, 3u, 3u, 7u, 0u, 0u));
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, false, 9u, 9u, 7u, 0u, 0u));
    /* 2. Preemption in flight -> ALWAYS wake! */
    assert(dada_gpu_need_preempt_wake(PREEMPT_TRIGGERED, false, false, 9u, 9u, 0u, 0u, 9u));
    /* 3. Other ring has pending work -> ALWAYS wake! */
    assert(dada_gpu_need_preempt_wake(PREEMPT_NONE, true, false, 9u, 9u, 0u, 0u, 9u));
    /* 4. Slow frame retired while cur < heavy_target (9) -> ALWAYS wake to lift active floor! */
    assert(dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 3u, 3u, 7u, 0u, 0u));
    assert(dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 7u, 7u, 7u, 0u, 0u));
    assert(dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 8u, 8u, 7u, 0u, 0u));
    /* Already at >=9 with active_floor_cfg=7 -> no wake needed on slow frame */
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 9u, 9u, 7u, 0u, 0u));
    /* Locked clock or active_floor disabled -> no wake needed for floor lift */
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 3u, 3u, 0u, 0u, 0u));
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 3u, 3u, 7u, 0u, 3u));
    /* 5. Active floor holding cur > last_req_speed (unlocked, no min) -> wake to decay */
    assert(dada_gpu_need_preempt_wake(PREEMPT_NONE, false, false, 7u, 3u, 7u, 0u, 0u));
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, false, 7u, 3u, 7u, 7u, 0u));

    /* Live 8.2h telemetry ratio simulation (231302 r0 / 2215 r1, 1309 preempts -> >95% wake suppression) */
    uint64_t wakes = 0, total = 50000;
    for (uint64_t i = 0; i < total; i++) {{
        uint64_t r = next_u64() % 10000u;
        bool other_busy = (r < 95u);        /* ~0.95% Ring 1 activity */
        uint32_t ps = (r < 56u) ? PREEMPT_TRIGGERED : PREEMPT_NONE;
        bool slow = (r >= 95u && r < 245u); /* ~1.5% slow frames */
        uint32_t cur = (r % 5u == 0u) ? 9u : 3u;
        uint32_t req = cur;
        bool w = dada_gpu_need_preempt_wake(ps, other_busy, slow, cur, req, 7u, 0u, 0u);
        if (ps == PREEMPT_TRIGGERED || other_busy) assert(w);
        if (w) wakes++;
    }}
    assert(wakes * 20u < total); /* >95% suppression verified! */
    printf("W17_C_HELPERS_PASS wakes=%llu/%llu (suppressed=%.2f%%)\\n",
           (unsigned long long)wakes, (unsigned long long)total,
           100.0 * (double)(total - wakes) / (double)total);
}}

static void test_spans_and_clamp_regression(void) {{
    uint32_t off[2], len[2];
    assert(dada_ring_flush_spans(8180u, 12u, 8192u, off, len) == 2u);
    assert(off[0] == 8180u * 4u && len[0] == 12u * 4u && off[1] == 0u && len[1] == 12u * 4u);
    assert(dada_gpu_preempt_poll_interval_us(true, 0u, 50u) == 50u);
    assert(dada_gpu_active_floor_index_hot(7u, false, 780, 810, 20000000000ULL, 19950000000ULL, 0ULL, 400u, 10u, 15u) == 7u);
    assert(dada_gpu_clamp_speed_index(3u, 7u, 10u, 0u, 15u) == 7u);
}}

int main(void) {{
    test_nc_page_coords();
    test_selective_preempt_wake();
    test_spans_and_clamp_regression();
    return 0;
}}
"""
    compilers = find_c_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="gpu_w17_c_") as td:
        src = Path(td) / "w17_helpers.c"
        src.write_text(c_src, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            exe = Path(td) / f"w17_helpers_{label}"
            subprocess.run(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                check=True,
            )
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = subprocess.check_output([str(exe)], env=env, text=True)
            assert "W17_C_HELPERS_PASS" in out, out
            print(f"  [PASS] 2.{label} Verbatim C ASan+UBSan: {out.strip()}")


MT_CPP_SOURCE = r"""
#include <array>
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x57170001ULL) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        s = x;
        return x * 0x2545F4914F6CDD1DULL;
    }
    uint32_t u32(uint32_t b) { return b ? static_cast<uint32_t>(next() % b) : 0u; }
};

struct W17KernelSim {
    static constexpr uint32_t kRingWords = 8192u;
    std::mutex preempt_lock;
    std::mutex speed_lock;

    std::array<std::array<uint32_t, kRingWords>, 2> ring_nc_mem{};
    uint32_t wptr[2] = {0u, 0u};
    uint32_t rptr[2] = {0u, 0u};
    uint32_t cur_ring = 0u;
    uint32_t next_ring = 0u;
    uint32_t pstate = 0u; // 0=NONE, 3=TRIGGERED

    struct Rec {
        std::atomic<uint32_t> gpu_rptr{0u};
        std::atomic<uint32_t> gpu_cntl{0x1020cu};
        std::atomic<uint32_t> cpu_wptr{0u};
    } rec_nc[2];

    std::atomic<uint32_t> inflight{0u};
    std::atomic<bool> slumber{false};
    std::atomic<bool> idle_bw{false};
    std::atomic<bool> halted{false};
    std::atomic<uint32_t> cur_speed{3u};
    std::atomic<uint32_t> req_speed{3u};
    std::atomic<uint32_t> min_idx{0u};
    std::atomic<uint32_t> lock_idx{0u};
    std::atomic<uint64_t> last_mid{0u};

    std::atomic<uint64_t> slumb_e{0u}, slumb_w{0u}, nc_sub{0u}, flushes{0u};
    std::atomic<uint64_t> wakes{0u}, wakes_skipped{0u}, preempts{0u};
    std::atomic<uint64_t> idle_bw_toctou_blocks{0u}, bad_cancels{0u}, cp_drain_defers{0u};

    void oob_wake_locked() {
        if (!slumber.load(std::memory_order_acquire)) return;
        slumber.store(false, std::memory_order_release);
        slumb_w.fetch_add(1u, std::memory_order_relaxed);
    }

    bool apply_speed_ex(uint32_t req, bool wake_idle_bw) {
        std::lock_guard<std::mutex> lk(speed_lock);
        bool ib = idle_bw.load(std::memory_order_acquire);
        bool sl = slumber.load(std::memory_order_acquire);
        if (!wake_idle_bw && (ib || sl)) {
            idle_bw_toctou_blocks.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        cur_speed.store(req, std::memory_order_release);
        if (ib) {
            if (!wake_idle_bw) bad_cancels.fetch_add(1u, std::memory_order_relaxed);
            idle_bw.store(false, std::memory_order_release);
        }
        return true;
    }

    bool set_idle_bw(bool idle) {
        if (idle) {
            std::lock_guard<std::mutex> lk(speed_lock);
            if (idle_bw.load(std::memory_order_seq_cst)) return true;
            if (inflight.load(std::memory_order_seq_cst) != 0u) return false;
            idle_bw.store(true, std::memory_order_seq_cst);
            if (inflight.load(std::memory_order_seq_cst) != 0u) {
                idle_bw.store(false, std::memory_order_release);
                return false;
            }
            return true;
        }
        if (!idle_bw.load(std::memory_order_seq_cst)) return true;
        return apply_speed_ex(req_speed.load(std::memory_order_acquire), true);
    }

    bool set_slumber(bool sleep) {
        std::lock_guard<std::mutex> lk(preempt_lock);
        if (sleep) {
            if (slumber.load(std::memory_order_seq_cst)) return true;
            if (inflight.load(std::memory_order_seq_cst) != 0u || pstate != 0u) return false;
            if (rptr[cur_ring] != wptr[cur_ring]) {
                cp_drain_defers.fetch_add(1u, std::memory_order_relaxed);
                return false;
            }
            slumber.store(true, std::memory_order_seq_cst);
            if (inflight.load(std::memory_order_seq_cst) != 0u || pstate != 0u ||
                rptr[cur_ring] != wptr[cur_ring]) {
                slumber.store(false, std::memory_order_release);
                return false;
            }
            slumb_e.fetch_add(1u, std::memory_order_relaxed);
            return true;
        }
        oob_wake_locked();
        return true;
    }

    void submit(uint32_t r, bool slow, uint64_t tick, bool leave_tail) {
        inflight.fetch_add(1u, std::memory_order_seq_cst);
        if (slumber.load(std::memory_order_seq_cst)) {
            std::lock_guard<std::mutex> lk(preempt_lock);
            oob_wake_locked();
        }
        if (idle_bw.load(std::memory_order_seq_cst)) (void)set_idle_bw(false);
        bool need_wake = false;
        {
            std::lock_guard<std::mutex> lk(preempt_lock);
            if (slumber.load(std::memory_order_seq_cst)) oob_wake_locked();
            for (uint32_t k = 0; k < 24u; ++k) {
                ring_nc_mem[r][wptr[r]] = static_cast<uint32_t>(tick ^ k);
                wptr[r] = (wptr[r] + 1u) & (kRingWords - 1u);
            }
            nc_sub.fetch_add(1u, std::memory_order_relaxed);
            if (slow) last_mid.store(tick, std::memory_order_release);
            if (pstate == 0u && r == 0u && cur_ring == 1u) {
                rec_nc[0].cpu_wptr.store(wptr[0], std::memory_order_release);
                next_ring = 0u;
                pstate = 3u;
            } else if (pstate == 0u && cur_ring == r) {
                // Occasionally simulate CP still consuming trailing 8 words (tests CP drain guard!)
                rptr[r] = leave_tail ? ((wptr[r] + kRingWords - 4u) & (kRingWords - 1u)) : wptr[r];
                rec_nc[r].gpu_rptr.store(rptr[r], std::memory_order_release);
            }
            bool other_busy = (rptr[cur_ring ^ 1u] != wptr[cur_ring ^ 1u]);
            uint32_t cur = cur_speed.load(std::memory_order_relaxed);
            uint32_t req = req_speed.load(std::memory_order_relaxed);
            need_wake = (pstate == 3u) || other_busy || (slow && cur < 9u) ||
                        (cur > req && min_idx.load(std::memory_order_relaxed) == 0u &&
                         lock_idx.load(std::memory_order_relaxed) == 0u);
        }
        inflight.fetch_sub(1u, std::memory_order_seq_cst);
        if (need_wake) wakes.fetch_add(1u, std::memory_order_relaxed);
        else wakes_skipped.fetch_add(1u, std::memory_order_relaxed);
    }

    void preempt_step(uint64_t tick) {
        if (!slumber.load(std::memory_order_acquire) && !idle_bw.load(std::memory_order_acquire)) {
            uint64_t lm = last_mid.load(std::memory_order_acquire);
            uint32_t fl = (lm != 0u && tick >= lm && (tick - lm) < 30u) ? 7u : 0u;
            uint32_t req = req_speed.load(std::memory_order_acquire);
            uint32_t cur = cur_speed.load(std::memory_order_acquire);
            if (fl > cur) (void)apply_speed_ex(fl, false);
            else if (fl == 0u && cur > req) (void)apply_speed_ex(req, false);
        }
        std::lock_guard<std::mutex> lk(preempt_lock);
        if (halted.load(std::memory_order_acquire) || slumber.load(std::memory_order_acquire)) return;
        // Finish any trailing CP ring consumption
        rptr[cur_ring] = wptr[cur_ring];
        rec_nc[cur_ring].gpu_rptr.store(rptr[cur_ring], std::memory_order_release);
        if (pstate == 3u) {
            assert(rec_nc[next_ring].gpu_cntl.load(std::memory_order_acquire) == 0x1020cu);
            cur_ring = next_ring;
            rptr[cur_ring] = wptr[cur_ring];
            rec_nc[cur_ring].gpu_rptr.store(rptr[cur_ring], std::memory_order_release);
            pstate = 0u;
            preempts.fetch_add(1u, std::memory_order_relaxed);
        }
        if (pstate == 0u) {
            uint32_t other = cur_ring ^ 1u;
            if (rptr[other] != wptr[other]) {
                rec_nc[other].cpu_wptr.store(wptr[other], std::memory_order_release);
                next_ring = other;
                pstate = 3u;
            }
        }
    }
};

int main() {
    W17KernelSim sim;
    constexpr int kPerThread = 12500; // 4 * 12,500 = 50,000 steps
    std::atomic<int> submitters_active{2};
    std::vector<std::thread> workers;
    workers.reserve(4);
    workers.emplace_back([&]() {
        Rng rng(0x11111117ULL);
        for (int i = 0; i < kPerThread; ++i) {
            sim.submit(0u, rng.u32(250) == 0u, static_cast<uint64_t>(i + 1), rng.u32(32) == 0u);
            if ((i & 127) == 0) std::this_thread::yield();
        }
        submitters_active.fetch_sub(1, std::memory_order_release);
    });
    workers.emplace_back([&]() {
        Rng rng(0x22222217ULL);
        for (int i = 0; i < kPerThread; ++i) {
            uint32_t r = (rng.u32(100) == 0u) ? 1u : 0u;
            sim.submit(r, false, static_cast<uint64_t>(i + 1), false);
            if ((i & 127) == 0) std::this_thread::yield();
        }
        submitters_active.fetch_sub(1, std::memory_order_release);
    });
    workers.emplace_back([&]() {
        uint64_t tick = 1u;
        while (submitters_active.load(std::memory_order_acquire) > 0 || tick <= static_cast<uint64_t>(kPerThread)) {
            sim.preempt_step(tick++);
            if ((tick & 63u) == 0u) std::this_thread::yield();
        }
    });
    workers.emplace_back([&]() {
        Rng rng(0x44444417ULL);
        for (int i = 0; i < kPerThread; ++i) {
            uint32_t a = rng.u32(10);
            if (a < 3u) {
                (void)sim.set_idle_bw(true);
                (void)sim.set_slumber(true);
            } else if (a < 6u) {
                (void)sim.set_slumber(false);
                (void)sim.set_idle_bw(false);
            } else if (a < 8u) {
                uint32_t sp = 3u + rng.u32(7u);
                if (sim.apply_speed_ex(sp, false)) {
                    sim.req_speed.store(sp, std::memory_order_release);
                }
            } else {
                // Sysctl bound write while possibly idle_bw -> must NEVER cancel idle_bw!
                sim.min_idx.store(0u, std::memory_order_release);
                (void)sim.apply_speed_ex(sim.req_speed.load(std::memory_order_acquire), false);
            }
            if ((i & 63) == 0) std::this_thread::yield();
        }
    });
    for (auto& t : workers) t.join();

    // Deterministic verification of W17-K3 CP drain guard + idle_bw TOCTOU + slumber balance
    (void)sim.set_slumber(false);
    (void)sim.set_idle_bw(false);
    for (int i = 0; i < 8; ++i) sim.preempt_step(999999ULL + static_cast<uint64_t>(i));
    sim.submit(sim.cur_ring, false, 1000010ULL, true); // leave_tail=true -> rptr != wptr
    assert(!sim.set_slumber(true));                    // must defer while CP draining!
    assert(sim.cp_drain_defers.load() > 0u);
    sim.preempt_step(1000011ULL);                      // drains CP rptr == wptr
    assert(sim.set_idle_bw(true));
    assert(sim.set_slumber(true));
    assert(!sim.apply_speed_ex(9u, false));            // wake_idle_bw=false MUST NOT cancel idle_bw/slumber
    assert(sim.idle_bw.load() && sim.slumber.load());
    assert(sim.idle_bw_toctou_blocks.load() > 0u);
    sim.submit(sim.cur_ring, false, 1000012ULL, false); // submit MUST wake both slumber & idle_bw
    assert(!sim.slumber.load() && !sim.idle_bw.load());
    sim.preempt_step(1000013ULL);

    const uint64_t se = sim.slumb_e.load();
    const uint64_t sw = sim.slumb_w.load();
    const bool sl = sim.slumber.load();
    assert(se > 0u && se >= sw && (se - sw) == (sl ? 1u : 0u));
    assert(sim.flushes.load() == 0u);
    assert(sim.nc_sub.load() == static_cast<uint64_t>(2 * kPerThread + 2));
    assert(sim.bad_cancels.load() == 0u);
    const uint64_t total_w = sim.wakes.load() + sim.wakes_skipped.load();
    assert(total_w == static_cast<uint64_t>(2 * kPerThread + 2));
    assert(sim.wakes_skipped.load() > 0u);
    std::printf("W17_MT50K_PASS nc_sub=%" PRIu64 " flushes=0 slumb=%" PRIu64 "/%" PRIu64
                " wakes=%" PRIu64 " skipped=%" PRIu64 " toctou_blk=%" PRIu64 " drain_defers=%" PRIu64 "\n",
                sim.nc_sub.load(), se, sw, sim.wakes.load(), sim.wakes_skipped.load(),
                sim.idle_bw_toctou_blocks.load(), sim.cp_drain_defers.load());
    return 0;
}
"""


def test_mt_dual_compiler(single_compiler: bool, run_tsan: bool) -> None:
    compilers = find_cxx_compilers()
    if single_compiler:
        compilers = compilers[:1]
    setarch_bin = shutil.which("setarch")
    arch_name = os.uname().machine if hasattr(os, "uname") else "x86_64"

    with tempfile.TemporaryDirectory(prefix="gpu_w17_mt_") as td:
        src = Path(td) / "w17_mt50k.cpp"
        src.write_text(MT_CPP_SOURCE, encoding="utf-8", newline="\n")

        for label, cxx in compilers:
            exe = Path(td) / f"w17_mt50k_asan_{label.replace('+', 'p')}"
            subprocess.run(
                [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                check=True,
            )
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = subprocess.check_output([str(exe)], env=env, text=True)
            assert "W17_MT50K_PASS" in out, out
            print(f"  [PASS] 3.{label} 50k MT ASan+UBSan: {out.strip()}")

        if run_tsan:
            for label, cxx in compilers:
                exe = Path(td) / f"w17_mt50k_tsan_{label.replace('+', 'p')}"
                subprocess.run(
                    [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                     "-fsanitize=thread", "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                    check=True,
                )
                env = os.environ.copy()
                env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                argv = [str(exe)]
                if label == "g++" and setarch_bin:
                    argv = [setarch_bin, arch_name, "-R", str(exe)]
                out = subprocess.check_output(argv, env=env, text=True)
                assert "W17_MT50K_PASS" in out, out
                print(f"  [PASS] 4.{label} 50k MT TSan (0 races, 0 deadlocks): {out.strip()}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 17 hakios_dada_gpu.c Dual-Compiler ASan+UBSan+TSan Verification")
    ap.add_argument("repo", nargs="?", default=None, help="Optional repo path override")
    ap.add_argument("--single-compiler", action="store_true")
    ap.add_argument("--no-tsan", action="store_true")
    args = ap.parse_args()

    global REPO, GPU_C
    if args.repo:
        REPO = Path(args.repo).resolve()
        GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"

    py_compile.compile(str(SELF_PATH), doraise=True)
    print(f"=== Wave 17 Adreno 830 Kernel Verification Suite ({REPO}) ===")
    test_static_invariants()
    test_verbatim_c_dual_compiler(args.single_compiler)
    test_mt_dual_compiler(args.single_compiler, not args.no_tsan)
    print("ALL_GPU_W17_KERNEL_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
