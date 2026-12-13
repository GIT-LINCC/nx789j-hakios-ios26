#!/usr/bin/env python3
"""Host ASan+UBSan unit + 50,000-iter fuzz suite for v58-wave23e cold Ring-1 burst wake
& post-tap/GPU-burst foreground CPU floor helpers in hakios_dada_gpu.c and hakios_dada_cpu.c.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
SELF_PATH = Path(__file__).resolve()


def find_cc() -> str:
    env_cc = os.environ.get("HOST_CC")
    if env_cc:
        return env_cc
    for cand in ("/usr/bin/clang", "clang", "gcc", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    line_start = src.rfind("\n", 0, idx)
    line_start = 0 if line_start < 0 else line_start + 1
    prev_end = line_start - 1
    while prev_end > 0:
        prev_start = src.rfind("\n", 0, prev_end)
        prev_start = 0 if prev_start < 0 else prev_start + 1
        prev_line = src[prev_start:prev_end].strip()
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool", "int", "void", "#define")):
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


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def test_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SELF_PATH, GPU_C, CPU_C):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    gpu_s = GPU_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    # Keep the source contract aligned with the 18 GPU tunables, including v80 LLCC controls.
    assert len(re.findall(r"\bTUNABLE\s*\(", gpu_s)) == 18
    assert len(re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)) == 4

    # FP_ARITH=0 on all new w23e pure helpers
    gpu_fn1 = extract_function(gpu_s, "dada_gpu_r1_inflight_burst_active(")
    gpu_fn2 = extract_function(gpu_s, "dada_gpu_r1_cold_wake_needed_w23e(")
    gpu_fn3 = extract_function(gpu_s, "dada_gpu_preempt_r1_watch_ms_w23e(")
    cpu_blk = between(
        cpu_s,
        "/* ---- Pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers",
        "/* ---- End pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers",
    )
    for label, blk in (
        ("dada_gpu_r1_inflight_burst_active", gpu_fn1),
        ("dada_gpu_r1_cold_wake_needed_w23e", gpu_fn2),
        ("dada_gpu_preempt_r1_watch_ms_w23e", gpu_fn3),
        ("hakios_dada_cpu.c w23e", cpu_blk),
    ):
        nc = strip_c_comments(blk)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {label}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {label}"

    # Wiring checks
    assert "dada_gpu_r1_cold_wake_needed_w23e(" in gpu_s
    assert "dada_gpu_preempt_r1_watch_ms_w23e(" in gpu_s
    assert "hakios_dada_cpu_gpu_burst_hint" in gpu_s
    assert "void\nhakios_dada_cpu_gpu_burst_hint(void)" in cpu_s
    assert "dada_cpu_burst_floor_khz_w23e(" in cpu_s
    print("  [1/2] Static LF=clean, zero new boot-args, FP_ARITH=0 & w23e wiring PASS")


def test_c_asan_fuzz() -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    gpu_defs = "\n".join(
        ln for ln in gpu_s.splitlines()
        if ln.startswith("#define DADA_GPU_R1_BURST_")
    )
    gpu_fn1 = extract_function(gpu_s, "dada_gpu_r1_inflight_burst_active(")
    gpu_fn2 = extract_function(gpu_s, "dada_gpu_r1_cold_wake_needed_w23e(")
    gpu_fn3 = extract_function(gpu_s, "dada_gpu_preempt_r1_watch_ms_w23e(")
    cpu_blk = between(
        cpu_s,
        "/* ---- Pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers",
        "/* ---- End pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

{gpu_defs}
{gpu_fn1}
{gpu_fn2}
{gpu_fn3}
{cpu_blk}

static uint64_t rng = 0x23e58c0ffee12345ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}}

int main(void) {{
    /* 1. dada_gpu_r1_inflight_burst_active: 12 ms threshold, dark=false, >2000 ms false (v77) */
    assert(!dada_gpu_r1_inflight_burst_active(1011999999ULL, 1000000000ULL, false));
    assert( dada_gpu_r1_inflight_burst_active(1012000000ULL, 1000000000ULL, false));
    assert( dada_gpu_r1_inflight_burst_active(3000000000ULL, 1000000000ULL, false));
    assert(!dada_gpu_r1_inflight_burst_active(3000000001ULL, 1000000000ULL, false));
    assert(!dada_gpu_r1_inflight_burst_active(1020000000ULL, 1000000000ULL, true));
    assert(!dada_gpu_r1_inflight_burst_active(1020000000ULL, 0ULL, false));
    assert(!dada_gpu_r1_inflight_burst_active(999999999ULL,  1000000000ULL, false));

    /* 2. dada_gpu_r1_cold_wake_needed_w23e */
    const uint64_t coal = 4000000ULL;
    /* Cold Ring-1 at 342 MHz (idx 3) < top (idx 13): MUST wake */
    assert( dada_gpu_r1_cold_wake_needed_w23e(1u, false, true, 7u, 3u, 0u, 0u, 14u, 20000000ULL, 0ULL, coal));
    /* Ring-0 UI never wakes */
    assert(!dada_gpu_r1_cold_wake_needed_w23e(0u, false, true, 7u, 3u, 0u, 0u, 14u, 20000000ULL, 0ULL, coal));
    /* Dark screen never wakes */
    assert(!dada_gpu_r1_cold_wake_needed_w23e(1u, true,  true, 7u, 3u, 0u, 0u, 14u, 20000000ULL, 0ULL, coal));
    /* Already armed (not 0->sub_ns transition) never re-wakes */
    assert(!dada_gpu_r1_cold_wake_needed_w23e(1u, false, false, 7u, 3u, 0u, 0u, 14u, 20000000ULL, 0ULL, coal));
    /* Already at top OPP or boot_cap or locked -> no wake */
    assert(!dada_gpu_r1_cold_wake_needed_w23e(1u, false, true, 7u, 13u, 0u, 0u, 14u, 20000000ULL, 0ULL, coal));
    assert(!dada_gpu_r1_cold_wake_needed_w23e(1u, false, true, 7u, 10u, 10u, 0u, 14u, 20000000ULL, 0ULL, coal));
    assert(!dada_gpu_r1_cold_wake_needed_w23e(1u, false, true, 7u, 3u, 0u, 13u, 14u, 20000000ULL, 0ULL, coal));
    /* Rate-limited inside coalesce window */
    assert(!dada_gpu_r1_cold_wake_needed_w23e(1u, false, true, 7u, 3u, 0u, 0u, 14u, 20000000ULL, 18000000ULL, coal));
    assert( dada_gpu_r1_cold_wake_needed_w23e(1u, false, true, 7u, 3u, 0u, 0u, 14u, 22000000ULL, 18000000ULL, coal));

    /* 3. dada_gpu_preempt_r1_watch_ms_w23e */
    /* Active cold Ring-1 caps 500/1000 ms idle sleep to 12 ms */
    assert(dada_gpu_preempt_r1_watch_ms_w23e(500u,  false, true,  1000ULL, 7u, 3u, 0u, 0u, 14u) == 12u);
    assert(dada_gpu_preempt_r1_watch_ms_w23e(1000u, false, true,  1000ULL, 7u, 3u, 0u, 0u, 14u) == 12u);
    assert(dada_gpu_preempt_r1_watch_ms_w23e(5u,    false, true,  1000ULL, 7u, 3u, 0u, 0u, 14u) == 5u);
    /* Idle Ring-1 or dark or at top OPP -> unchanged */
    assert(dada_gpu_preempt_r1_watch_ms_w23e(500u,  false, false, 1000ULL, 7u, 3u, 0u, 0u, 14u) == 500u);
    assert(dada_gpu_preempt_r1_watch_ms_w23e(500u,  true,  true,  1000ULL, 7u, 3u, 0u, 0u, 14u) == 500u);
    assert(dada_gpu_preempt_r1_watch_ms_w23e(500u,  false, true,  0ULL,    7u, 3u, 0u, 0u, 14u) == 500u);
    assert(dada_gpu_preempt_r1_watch_ms_w23e(500u,  false, true,  1000ULL, 7u, 13u, 0u, 0u, 14u) == 500u);
    assert(dada_gpu_preempt_r1_watch_ms_w23e(500u,  false, true,  1000ULL, 7u, 3u, 0u, 13u, 14u) == 500u);

    /* 4. dada_cpu_burst_floor_khz_w23e */
    /* Dark, eco, gaming, hot batt L2/L3 -> strictly 0 */
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u, 1000u, 1785600u, true,  0u, 100000000ULL, 50000000ULL) == 0ULL);
    assert(dada_cpu_burst_floor_khz_w23e(2, 1, 0u, 1000u, 1555200u, false, 0u, 100000000ULL, 50000000ULL) == 0ULL);
    assert(dada_cpu_burst_floor_khz_w23e(0, 1, 0u, 1000u, 1785600u, false, 0u, 100000000ULL, 50000000ULL) == 0ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 2, 0u, 1000u, 1785600u, false, 0u, 100000000ULL, 50000000ULL) == 0ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u, 1000u, 1555200u, false, 2u, 100000000ULL, 50000000ULL) == 0ULL);
    /* Quiet bright idle (stale touch & stale gpu burst, OR low busy) -> strictly 0 */
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u, 1000u, 1785600u, false, 0u, 900000000ULL, 350000000ULL) == 0ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u,  500u, 1785600u, false, 0u, 100000000ULL, 50000000ULL) == 0ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u,  800u, 1785600u, false, 0u, 100000000ULL, 999999999ULL) == 0ULL);
    /* Post-tap saturated decode (t=450ms, batt_lvl=1, busy=100%): snaps Perf -> 2227.2 MHz, Prime -> knee! */
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u, 1000u, 1555200u, false, 1u, 450000000ULL, UINT64_MAX) == 2227200ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u,  880u, 1555200u, false, 1u, 450000000ULL, UINT64_MAX) == 1555200ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 1u,  950u, 1958400u, false, 1u, 450000000ULL, UINT64_MAX) == 1958400ULL);
    /* Active Ring-1 GPU burst (t=120ms, busy=80%): snaps Perf -> knee; busy=95% -> 2227.2 MHz */
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u,  800u, 1785600u, false, 0u, UINT64_MAX, 120000000ULL) == 1785600ULL);
    assert(dada_cpu_burst_floor_khz_w23e(1, 1, 0u,  950u, 1785600u, false, 0u, UINT64_MAX, 120000000ULL) == 2227200ULL);

    /* 5. 50,000-iteration randomized fuzz */
    for (int i = 0; i < 50000; i++) {{
        bool dark = (next_u64() & 1ULL) != 0;
        uint32_t r = (uint32_t)(next_u64() % 3ULL);
        bool armed = (next_u64() & 2ULL) != 0;
        uint32_t cfg = (uint32_t)(next_u64() % 12ULL);
        uint32_t cur = (uint32_t)(next_u64() % 16ULL);
        uint32_t bcap = (uint32_t)(next_u64() % 16ULL);
        uint32_t lck = (uint32_t)(next_u64() % 16ULL);
        uint32_t sp = (uint32_t)(next_u64() % 18ULL);
        uint64_t sub = next_u64() % 5000000000ULL;
        uint64_t lw = next_u64() % 5000000000ULL;
        bool wk = dada_gpu_r1_cold_wake_needed_w23e(r, dark, armed, cfg, cur, bcap, lck, sp, sub, lw, 4000000ULL);
        if (dark || r != 1u || !armed || cfg == 0u || lck != 0u || sp <= 1u) {{
            assert(!wk);
        }}
        uint32_t base_w = (uint32_t)(1u + (next_u64() % 2000ULL));
        uint32_t w = dada_gpu_preempt_r1_watch_ms_w23e(base_w, dark, armed, sub, cfg, cur, bcap, lck, sp);
        assert(w <= base_w && w >= 1u);
        if (dark || !armed || sub == 0ULL) {{
            assert(w == base_w);
        }}
        int eff = (int)(next_u64() % 3ULL);
        int prof = (int)(next_u64() % 3ULL);
        uint32_t dom = (uint32_t)(next_u64() % 3ULL);
        uint32_t busy = (uint32_t)(next_u64() % 1200ULL);
        uint32_t knee = 1555200u + (uint32_t)(next_u64() % 700000ULL);
        uint32_t blvl = (uint32_t)(next_u64() % 4ULL);
        uint64_t ts = next_u64() % 2000000000ULL;
        uint64_t gs = next_u64() % 1000000000ULL;
        uint64_t fl = dada_cpu_burst_floor_khz_w23e(eff, prof, dom, busy, knee, dark, blvl, ts, gs);
        if (dark || eff <= 0 || eff >= 2 || prof == 2 || blvl >= 2u || dom > 1u) {{
            assert(fl == 0ULL);
        }}
        assert(fl <= 3000000ULL);
    }}
    puts("  [2/2] Verbatim C ASan+UBSan unit + 50,000-iter fuzz tests PASS");
    return 0;
}}
"""
    cc = find_cc()
    with tempfile.TemporaryDirectory() as td:
        src_p = Path(td) / "test_w23e.c"
        bin_p = Path(td) / "test_w23e"
        src_p.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src_p), "-o", str(bin_p)]
        if os.name == "nt":
            cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", str(src_p), "-o", str(bin_p) + ".exe"]
            bin_p = Path(str(bin_p) + ".exe")
        subprocess.run(cmd, check=True)
        subprocess.run([str(bin_p)], check=True)


def main() -> int:
    print("=== v58-wave23e Cold Ring-1 & Post-Tap Burst Host Suite ===")
    test_static()
    test_c_asan_fuzz()
    print("W23E_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
