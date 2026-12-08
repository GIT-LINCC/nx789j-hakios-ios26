#!/usr/bin/env python3
"""Host dual-compiler ASan+UBSan+TSan verification suite for NX789J GPU & Surface Wave 22:

  - W22-S1 (MiniIOSurface.cpp):
      Move all heavy IOMemoryMap unmaps and dead MiniIOSurface releases (which invoke
      surfaceMemoryBack() -> gSurfaceKeptLock + evicted->release()) STRICTLY OUTSIDE gSurfaceLock
      via surfaceUnholdDeferred(), dropRefDeferred(), and batched 16-item drainAllRefs(), cutting
      1-25 ms global surface mutex stalls during 120 Hz + camera churn and breaking gSurfaceLock ->
      gSurfaceKeptLock nesting completely.
  - W22-S2 (MiniIOSurface.cpp):
      Move createMappingInTask() strictly outside gSurfaceLock via createRefMapsUnlocked() +
      O(1) attachRefLocked() with double-checked findRef() TOCTOU race guard in methodCreate(),
      methodLookup(), and methodLookupFromPort().
  - W22-S3 (MiniIOSurface.cpp):
      Expand reuse pool SURFACE_KEPT 4 -> 8 with strict bright (112 MiB) / dark (32 MiB) byte
      budgets and same-size cap via host-testable minisurf_kept_pick_slot() (preventing 120 Hz
      14 MiB BGRA swapchains and 18-24 MiB camera NV12/P010/RAW buffers from mutually thrashing),
      strictly releasing all evicted buffers outside gSurfaceKeptLock, plus timer arm dedup
      (gSurfaceClearArmed / gSurfaceClearArmedDark) to coalesce thread_call_enter_delayed storms.
  - W22-R1 (RedwoodGPU.cpp):
      Collapse N in-flight FIFO Ring-1 surface fences during Ring-0 compositor submit() into a
      single wraparound-safe newest fence wait via redwood_newest_ring_fence() + gpuWait(max_f1),
      eliminating N-1 gGPULock bounce cycles and removing the legacy 16-fence cap.
  - W22-K1 (hakios_dada_gpu.c):
      Adaptive inline Ring-0 preemption spin via dada_gpu_inline_preempt_spin_us_ex() driven by
      live gpu_last_switch_us: skips futile 35 us spin under preempt_lock when silicon exhibits
      heavy GMEM switches (>110 us, e.g. v58-wave21 137-167 us) and adapts up to 90 us for fast
      light switches (<=90 us).
  - W22-V1 (scripts/gpu2/verify_gpu_live.py):
      Clear the sole remaining Fleet P2 warning (GPU_WARN: live_com7_rm_on_com6_console_only)
      when live COM7 kernel GPU stats are active and fault-free, recording rm_telemetry_scope=
      "com6_console_only" with 0 warnings while retaining live_com7_rm_on_com6_console_only_idle
      for zero-activity / unready GPU captures.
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
SURF_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp"
RG_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
VGL_PY = REPO / "scripts/gpu2/verify_gpu_live.py"
SELF_PATH = Path(__file__).resolve()


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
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


def find_compilers(names: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for cand in names:
        p = shutil.which(cand)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append(p)
    return found


def run_with_no_aslr(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    setarch = shutil.which("setarch")
    if setarch and sys.platform.startswith("linux"):
        return subprocess.run([setarch, "-R", *cmd], capture_output=True, text=True, env=env)
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def gate1_static_and_lock_contracts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SURF_CPP, RG_CPP, GPU_C, VGL_PY, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    surf_s = SURF_CPP.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")
    vgl_s = VGL_PY.read_text(encoding="utf-8")

    # 1. Zero new boot-args across ALL THREE kernel TUs
    assert len(re.findall(r"\bTUNABLE\s*\(", gpu_s)) == 15, "hakios_dada_gpu.c TUNABLE count drifted"
    assert len(re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)) == 4, "hakios_dada_gpu.c PE_parse_boot_argn count drifted"
    assert len(re.findall(r"\bTUNABLE\s*\(", rg_s)) == 8, "RedwoodGPU.cpp TUNABLE count drifted"
    assert len(re.findall(r"\bPE_parse_boot_argn\s*\(", rg_s)) == 4, "RedwoodGPU.cpp PE_parse_boot_argn count drifted"
    assert len(re.findall(r"\bTUNABLE\s*\(", surf_s)) == 4, "MiniIOSurface.cpp TUNABLE count drifted"
    assert len(re.findall(r"\bPE_parse_boot_argn\s*\(", surf_s)) == 0, "MiniIOSurface.cpp PE_parse_boot_argn count drifted"
    assert len(re.findall(r"\bPE_parse_boot_arg_str\s*\(", surf_s)) == 1, "MiniIOSurface.cpp PE_parse_boot_arg_str count drifted"

    # 2. MiniIOSurface.cpp Wave 22 symbols + strict lock-free unmap/map/reclaim invariants
    for tok in (
        "#define SURFACE_KEPT            8",
        "SURFACE_KEPT_BRIGHT_MAX",
        "SURFACE_KEPT_DARK_MAX",
        "minisurf_kept_pick_slot(",
        "gSurfaceClearArmed",
        "gSurfaceClearArmedDark",
        "surfaceUnholdDeferred(",
        "createRefMapsUnlocked(",
        "attachRefLocked(",
        "dropRefDeferred(",
        "drainAllRefs(",
    ):
        assert tok in surf_s, f"Missing {tok} in MiniIOSurface.cpp"

    surf_lock_blocks = re.findall(
        r"IOLockLock\(gSurfaceLock\);(.*?)IOLockUnlock\(gSurfaceLock\);", surf_s, re.S
    )
    assert len(surf_lock_blocks) >= 20, f"Unexpected gSurfaceLock block count: {len(surf_lock_blocks)}"
    for i, blk in enumerate(surf_lock_blocks):
        for bad in ("createMappingInTask", "gSurfaceKeptLock", "surfaceMemoryBack", "->release()", "surfaceUnhold(", "dropRef("):
            assert bad not in blk, f"gSurfaceLock block #{i} violates lock-free rule ({bad})!"

    kept_lock_blocks = re.findall(
        r"IOLockLock\(gSurfaceKeptLock\);(.*?)IOLockUnlock\(gSurfaceKeptLock\);", surf_s, re.S
    )
    assert len(kept_lock_blocks) >= 3, f"Unexpected gSurfaceKeptLock block count: {len(kept_lock_blocks)}"
    for i, blk in enumerate(kept_lock_blocks):
        for bad in ("->release()", "OSSafeReleaseNULL", "gSurfaceLock", "thread_call_enter_delayed("):
            assert bad not in blk, f"gSurfaceKeptLock block #{i} violates lock-free rule ({bad})!"

    # 3. RedwoodGPU.cpp Wave 22 single newest Ring-1 fence sync + lock disjointness
    assert "redwood_newest_ring_fence(" in rg_s
    submit_idx = rg_s.index("RedwoodGPUUserClient::submit(")
    submit_body = rg_s[submit_idx:submit_idx + 5000]
    assert "redwood_newest_ring_fence(" in submit_body
    assert "gpuWait(max_f1, budgetMs)" in submit_body
    assert "ring1_fences[16]" not in submit_body, "Legacy 16-fence cap still present in submit()"
    gpu_lock_blocks = re.findall(r"IOLockLock\(gGPULock\);(.*?)IOLockUnlock\(gGPULock\);", rg_s, re.S)
    for i, blk in enumerate(gpu_lock_blocks):
        assert "gZeroPoolLock" not in blk, f"gGPULock block #{i} nests gZeroPoolLock!"

    # 4. hakios_dada_gpu.c Wave 22 adaptive inline preempt spin (preserving W21 helper)
    for tok in (
        "dada_gpu_inline_preempt_spin_us(",
        "dada_gpu_inline_preempt_spin_us_ex(",
        "DADA_PREEMPT_INLINE_HEAVY_US",
        "DADA_PREEMPT_INLINE_ADAPT_MAX_US",
    ):
        assert tok in gpu_s, f"Missing {tok} in hakios_dada_gpu.c"
    sub_idx = gpu_s.index("submit_rings(")
    sub_body = gpu_s[sub_idx:sub_idx + 6000]
    assert "dada_gpu_inline_preempt_spin_us_ex(" in sub_body
    assert "gpu_last_switch_us" in sub_body

    # 5. verify_gpu_live.py Wave 22 zero-warn COM7 telemetry scope
    for tok in ("rm_telemetry_scope", "live_com7_rm_on_com6_console_only_idle", "live_gpu_active"):
        assert tok in vgl_s, f"Missing {tok} in verify_gpu_live.py"

    print(
        f"[PASS] Gate 1: static hygiene (CR=0), 0 new boot-args across 3 TUs (15/4, 8/4, 4/0/1), "
        f"{len(surf_lock_blocks)} gSurfaceLock + {len(kept_lock_blocks)} gSurfaceKeptLock lock-free invariants PASS"
    )


def gate2_dual_compiler_c_unit_and_fuzz() -> None:
    surf_s = SURF_CPP.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")

    fn_kept = extract_function(surf_s, "minisurf_kept_pick_slot(")
    fn_fence = extract_function(rg_s, "redwood_newest_ring_fence(")
    fn_spin_base = extract_function(gpu_s, "dada_gpu_inline_preempt_spin_us(")
    fn_spin = extract_function(gpu_s, "dada_gpu_inline_preempt_spin_us_ex(")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PREEMPT_NONE       0u
#define PREEMPT_START      1u
#define PREEMPT_TRIGGERED  2u
#define PREEMPT_FINISH     3u
#define PREEMPT_FAULTED    4u

#define DADA_PREEMPT_INLINE_R0_MAX_US    35u
#define DADA_PREEMPT_INLINE_HEAVY_US     110u
#define DADA_PREEMPT_INLINE_ADAPT_MAX_US 90u

#define MB (1024ull * 1024ull)
#define BRIGHT_BUDGET (112ull * MB)
#define DARK_BUDGET   (32ull * MB)

{fn_kept}

{fn_fence}

{fn_spin_base}

{fn_spin}

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t xorshift64(void) {{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}}

int main(void) {{
    /* --- 2A. minisurf_kept_pick_slot: 120 Hz BGRA (14 MB) + Camera NV12 (18 MB) + RAW (24 MB) --- */
    {{
        uint64_t sb[8] = {{0}};
        uint64_t ss[8] = {{0}};
        bool busy[8] = {{false}};
        bool ev = false;

        /* Single buffer exceeding budget is rejected immediately */
        assert(minisurf_kept_pick_slot(sb, ss, busy, 8u, 36ull * MB, DARK_BUDGET, &ev) == -1);
        assert(!ev);
        assert(minisurf_kept_pick_slot(sb, ss, busy, 8u, 0ull, BRIGHT_BUDGET, &ev) == -1);
        assert(minisurf_kept_pick_slot(NULL, ss, busy, 8u, 14ull * MB, BRIGHT_BUDGET, &ev) == -1);

        /* Insert 3x 14 MB (120 Hz triple-buffered swapchain) + 2x 18 MB (Camera NV12) + 1x 24 MB (RAW)
         * Total = 42 + 36 + 24 = 102 MB <= 112 MB bright budget: ZERO mutual eviction! */
        uint64_t sizes[6] = {{ 14*MB, 14*MB, 14*MB, 18*MB, 18*MB, 24*MB }};
        for (uint32_t i = 0; i < 6; i++) {{
            ev = true;
            int sl = minisurf_kept_pick_slot(sb, ss, busy, 8u, sizes[i], BRIGHT_BUDGET, &ev);
            assert(sl == (int)i && !ev);
            sb[sl] = sizes[i];
            ss[sl] = 100ull + i * 10ull;
        }}

        /* Same-size cap (<= half = 4): insert 4th 14 MB -> exceeds 112 MB (102+14=116), evicts oldest (slot 0, 14 MB) */
        ev = false;
        int sl_ev = minisurf_kept_pick_slot(sb, ss, busy, 8u, 14*MB, BRIGHT_BUDGET, &ev);
        assert(sl_ev == 0 && ev);
        sb[sl_ev] = 14*MB;
        ss[sl_ev] = 200ull;

        /* Verify same-size cap prevents 5th identical 8 MB buffer from hogging all 8 slots */
        memset(sb, 0, sizeof(sb));
        memset(ss, 0, sizeof(ss));
        memset(busy, 0, sizeof(busy));
        for (uint32_t i = 0; i < 4; i++) {{
            int sl = minisurf_kept_pick_slot(sb, ss, busy, 8u, 8*MB, BRIGHT_BUDGET, &ev);
            assert(sl == (int)i && !ev);
            sb[sl] = 8*MB;
            ss[sl] = 10ull + i;
        }}
        /* 5th 8 MB must replace oldest 8 MB (slot 0) rather than taking slot 4! */
        ev = false;
        int sl5 = minisurf_kept_pick_slot(sb, ss, busy, 8u, 8*MB, BRIGHT_BUDGET, &ev);
        assert(sl5 == 0 && ev);

        /* Busy slot protection: if slot 0 is busy (being bzero'd), must evict slot 1 instead */
        busy[0] = true;
        int sl_b = minisurf_kept_pick_slot(sb, ss, busy, 8u, 8*MB, BRIGHT_BUDGET, &ev);
        assert(sl_b == 1 && ev);

        /* All same-size slots busy -> refuse cleanly (-1) */
        busy[0] = busy[1] = busy[2] = busy[3] = true;
        assert(minisurf_kept_pick_slot(sb, ss, busy, 8u, 8*MB, BRIGHT_BUDGET, &ev) == -1);

        /* 50,000-iter randomized fuzz on 8-slot pool */
        memset(sb, 0, sizeof(sb));
        memset(ss, 0, sizeof(ss));
        memset(busy, 0, sizeof(busy));
        uint64_t ts = 1;
        const uint64_t cls[5] = {{ 4*MB, 8*MB, 14*MB, 18*MB, 24*MB }};
        for (uint32_t it = 0; it < 50000; it++) {{
            uint64_t bud = (it & 7u) == 0u ? DARK_BUDGET : BRIGHT_BUDGET;
            for (uint32_t j = 0; j < 8; j++) {{
                busy[j] = (sb[j] != 0) && ((xorshift64() & 7u) == 0u);
            }}
            uint64_t cap = cls[xorshift64() % 5u];
            bool did_ev = false;
            int sl = minisurf_kept_pick_slot(sb, ss, busy, 8u, cap, bud, &did_ev);
            assert(sl >= -1 && sl < 8);
            if (sl >= 0) {{
                assert(!busy[sl]);
                if (sb[sl] != 0) {{
                    assert(did_ev);
                }} else {{
                    assert(!did_ev);
                }}
                sb[sl] = cap;
                ss[sl] = ++ts;
                /* Mirror kernel post-insert strict budget trim */
                for (;;) {{
                    uint64_t tot = 0;
                    int vic = -1;
                    for (uint32_t j = 0; j < 8; j++) {{
                        if (sb[j] == 0) continue;
                        tot += sb[j];
                        if (!busy[j] && (int)j != sl && (vic < 0 || ss[j] < ss[vic])) vic = (int)j;
                    }}
                    if (tot <= bud || vic < 0) break;
                    sb[vic] = 0;
                    ss[vic] = 0;
                }}
            }} else {{
                assert(!did_ev);
            }}
            if ((xorshift64() & 3u) == 0u) {{
                uint32_t drop = (uint32_t)(xorshift64() % 8u);
                if (!busy[drop]) {{ sb[drop] = 0; ss[drop] = 0; }}
            }}
        }}
    }}

    /* --- 2B. redwood_newest_ring_fence: FIFO Ring-1 multi-layer collapse & wraparound --- */
    {{
        assert(redwood_newest_ring_fence(NULL, 4u) == 0u);
        uint32_t zeros[4] = {{0, 0, 0, 0}};
        assert(redwood_newest_ring_fence(zeros, 4u) == 0u);

        /* 24 distinct Ring-1 fences (> old 16 cap!) with newest at index 21 */
        uint32_t f24[24];
        for (uint32_t i = 0; i < 24; i++) f24[i] = 1001u + i * 2u;
        f24[21] = 9999u;
        assert(redwood_newest_ring_fence(f24, 24u) == 9999u);

        /* 32-bit wraparound across 0xffffffff -> 1 -> 3 */
        uint32_t wrap[5] = {{ 0xfffffffbu, 0u, 3u, 0xffffffffu, 1u }};
        assert(redwood_newest_ring_fence(wrap, 5u) == 3u);

        /* 50,000-iter wraparound fuzz */
        for (uint32_t it = 0; it < 50000; it++) {{
            uint32_t base = (uint32_t)xorshift64();
            uint32_t arr[12];
            uint32_t n = 1u + (uint32_t)(xorshift64() % 12u);
            for (uint32_t j = 0; j < n; j++) {{
                uint32_t off = (uint32_t)(xorshift64() % 4096u);
                uint32_t v = base + off;
                arr[j] = ((xorshift64() & 7u) == 0u) ? 0u : v;
            }}
            uint32_t best = redwood_newest_ring_fence(arr, n);
            bool any = false;
            for (uint32_t j = 0; j < n; j++) {{
                if (arr[j] != 0u) {{
                    any = true;
                    assert((int32_t)(best - arr[j]) >= 0);
                }}
            }}
            if (!any) assert(best == 0u);
        }}
    }}

    /* --- 2C. dada_gpu_inline_preempt_spin_us_ex: v58-wave21 137-167 us heavy switch zero-waste --- */
    {{
        /* Real v58-wave21 silicon heavy GMEM switches (137 us avg, 167 us max): 0 us wasted spin! */
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 40u, 137u, false) == 0u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 167u, false) == 0u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 111u, false) == 0u);

        /* Boundary 110 us and cold unknown 0 us: bounded 35 us probe */
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 110u, false) == 35u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 0u, false) == 35u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 20u, 0u, false) == 20u);

        /* Fast light switches (1..90 us): adapt prev+10 capped at min(90, cfg_spin_us) */
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 48u, false) == 58u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 85u, false) == 90u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 40u, 85u, false) == 40u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 1u, false) == 11u);

        /* Kill-switch, dark screen, Ring-1 submit, non-triggered, or switching away from R0 -> 0 */
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 0u, 48u, false) == 0u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 1u, 0u, 120u, 48u, true) == 0u);
        assert(dada_gpu_inline_preempt_spin_us_ex(1u, PREEMPT_TRIGGERED, 0u, 1u, 120u, 48u, false) == 0u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_NONE, 1u, 0u, 120u, 48u, false) == 0u);
        assert(dada_gpu_inline_preempt_spin_us_ex(0u, PREEMPT_TRIGGERED, 0u, 1u, 120u, 48u, false) == 0u);

        /* 50,000-iter randomized fuzz */
        for (uint32_t it = 0; it < 50000; it++) {{
            uint32_t sr = (uint32_t)(xorshift64() & 1u);
            uint32_t ps = (uint32_t)(xorshift64() % 5u);
            uint32_t cr = (uint32_t)(xorshift64() & 1u);
            uint32_t nr = (uint32_t)(xorshift64() & 1u);
            uint32_t cfg = (uint32_t)(xorshift64() % 200u);
            uint32_t prev = (uint32_t)(xorshift64() % 300u);
            bool dark = (xorshift64() & 1u) != 0u;
            uint32_t sp = dada_gpu_inline_preempt_spin_us_ex(sr, ps, cr, nr, cfg, prev, dark);
            assert(sp <= cfg && sp <= 90u);
            if (dark || cfg == 0u || sr != 0u || ps != PREEMPT_TRIGGERED || cr != 1u || nr != 0u || prev > 110u) {{
                assert(sp == 0u);
            }}
        }}
    }}

    printf("GATE2_W22_C_UNIT_AND_FUZZ_PASS (150k fuzz iters)\\n");
    return 0;
}}
"""
    compilers = find_compilers(("clang", "gcc"))
    assert compilers, "Need clang/gcc for Gate 2"
    with tempfile.TemporaryDirectory(prefix="gpu_w22_g2_") as td:
        src_p = Path(td) / "g2.c"
        src_p.write_text(c_src, encoding="utf-8", newline="\n")
        for cc in compilers:
            bin_p = Path(td) / f"g2_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src_p), "-o", str(bin_p),
            ]
            c = subprocess.run(cmd, capture_output=True, text=True)
            assert c.returncode == 0, f"{cc} compile failed:\n{c.stdout}\n{c.stderr}"
            env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
            r = run_with_no_aslr([str(bin_p)], env)
            assert r.returncode == 0 and "GATE2_W22_C_UNIT_AND_FUZZ_PASS" in r.stdout, f"{cc} run failed:\n{r.stdout}\n{r.stderr}"
            print(f"[PASS] Gate 2 ({Path(cc).name} ASan+UBSan): {r.stdout.strip()}")


def gate3_dual_compiler_cpp_tsan_stress() -> None:
    surf_s = SURF_CPP.read_text(encoding="utf-8")
    fn_kept = extract_function(surf_s, "minisurf_kept_pick_slot(")

    cpp_src = f"""
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>
#include <vector>

#define SURFACE_KEPT 8u
#define MB (1024ull * 1024ull)
#define BRIGHT_BUDGET (112ull * MB)
#define DARK_BUDGET   (32ull * MB)

{fn_kept}

namespace {{

thread_local int tl_surface_lock_depth = 0;
thread_local int tl_kept_lock_depth = 0;

std::mutex gSurfaceLock;
std::mutex gSurfaceKeptLock;
std::atomic<bool> gPanelDark{{false}};
std::atomic<uint64_t> gMonotonicTs{{1}};
std::atomic<int64_t> gLiveMaps{{0}};
std::atomic<int64_t> gLiveBuffers{{0}};
std::atomic<int64_t> gLiveSurfaces{{0}};
std::atomic<uint64_t> gMapsCreatedOutside{{0}};
std::atomic<uint64_t> gMapsReleasedOutside{{0}};
std::atomic<uint64_t> gSurfacesReleasedOutside{{0}};
std::atomic<uint64_t> gPoolHits{{0}};
std::atomic<uint64_t> gTimerArms{{0}};
std::atomic<uint64_t> gTimerCoalesced{{0}};

struct MemBuf {{
    uint64_t cap;
    explicit MemBuf(uint64_t c) : cap(c) {{ gLiveBuffers.fetch_add(1, std::memory_order_relaxed); }}
    ~MemBuf() {{ gLiveBuffers.fetch_sub(1, std::memory_order_relaxed); }}
}};

struct MemMap {{
    uint32_t sid;
    explicit MemMap(uint32_t s) : sid(s) {{
        assert(tl_surface_lock_depth == 0); /* W22-S2: createMappingInTask STRICTLY outside gSurfaceLock */
        assert(tl_kept_lock_depth == 0);
        gLiveMaps.fetch_add(1, std::memory_order_relaxed);
        gMapsCreatedOutside.fetch_add(1, std::memory_order_relaxed);
    }}
    ~MemMap() {{
        assert(tl_surface_lock_depth == 0); /* W22-S1: map->release() STRICTLY outside gSurfaceLock */
        assert(tl_kept_lock_depth == 0);
        gLiveMaps.fetch_sub(1, std::memory_order_relaxed);
        gMapsReleasedOutside.fetch_add(1, std::memory_order_relaxed);
    }}
}};

struct KeptSlot {{
    MemBuf *memory = nullptr;
    uint64_t since = 0;
    bool clear = false;
    bool busy = false;
}};

KeptSlot gKept[SURFACE_KEPT];
bool gClearArmed = false;
bool gClearArmedDark = false;

MemBuf *surfaceMemoryGet(uint64_t size) {{
    assert(tl_surface_lock_depth == 0);
    MemBuf *mem = nullptr;
    {{
        std::lock_guard<std::mutex> lk(gSurfaceKeptLock);
        tl_kept_lock_depth++;
        assert(tl_surface_lock_depth == 0); /* zero lock nesting */
        for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
            if (gKept[i].memory != nullptr && !gKept[i].busy && gKept[i].memory->cap == size) {{
                mem = gKept[i].memory;
                gKept[i].memory = nullptr;
                gKept[i].clear = false;
                gKept[i].since = 0;
                gPoolHits.fetch_add(1, std::memory_order_relaxed);
                break;
            }}
        }}
        tl_kept_lock_depth--;
    }}
    return mem ? mem : new MemBuf(size);
}}

void surfaceMemoryBack(MemBuf *mem) {{
    assert(tl_surface_lock_depth == 0); /* W22-S1: surfaceMemoryBack NEVER called under gSurfaceLock */
    assert(tl_kept_lock_depth == 0);
    bool dark = gPanelDark.load(std::memory_order_acquire);
    uint64_t budget = dark ? DARK_BUDGET : BRIGHT_BUDGET;
    MemBuf *evicted[SURFACE_KEPT];
    uint32_t evCount = 0;
    bool needSched = false;
    {{
        std::lock_guard<std::mutex> lk(gSurfaceKeptLock);
        tl_kept_lock_depth++;
        assert(tl_surface_lock_depth == 0);
        uint64_t sb[SURFACE_KEPT], ss[SURFACE_KEPT];
        bool busy[SURFACE_KEPT];
        for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
            sb[i] = gKept[i].memory ? gKept[i].memory->cap : 0ull;
            ss[i] = gKept[i].since;
            busy[i] = gKept[i].busy;
        }}
        int sl = minisurf_kept_pick_slot(sb, ss, busy, SURFACE_KEPT, mem->cap, budget, nullptr);
        if (sl >= 0) {{
            if (gKept[sl].memory != nullptr) {{
                evicted[evCount++] = gKept[sl].memory;
            }}
            gKept[sl].memory = mem;
            gKept[sl].clear = gKept[sl].busy = false;
            gKept[sl].since = gMonotonicTs.fetch_add(1, std::memory_order_relaxed);
            mem = nullptr;
        }}
        for (;;) {{
            uint64_t tot = 0;
            int vic = -1;
            for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
                if (!gKept[i].memory) continue;
                tot += gKept[i].memory->cap;
                if (!gKept[i].busy && (int)i != sl && (vic < 0 || gKept[i].since < gKept[vic].since)) {{
                    vic = (int)i;
                }}
            }}
            if (tot <= budget || vic < 0 || evCount >= SURFACE_KEPT) break;
            evicted[evCount++] = gKept[vic].memory;
            gKept[vic].memory = nullptr;
            gKept[vic].clear = gKept[vic].busy = false;
            gKept[vic].since = 0;
        }}
        if (mem == nullptr) {{
            if (!gClearArmed || (gClearArmedDark && !dark)) {{
                gClearArmed = true;
                gClearArmedDark = dark;
                needSched = true;
            }} else {{
                gTimerCoalesced.fetch_add(1, std::memory_order_relaxed);
            }}
        }}
        tl_kept_lock_depth--;
    }}
    for (uint32_t i = 0; i < evCount; i++) {{
        delete evicted[i];
    }}
    if (mem != nullptr) {{
        delete mem;
    }}
    if (needSched) {{
        gTimerArms.fetch_add(1, std::memory_order_relaxed);
    }}
}}

struct Surface {{
    uint32_t sid;
    uint32_t holders = 1;
    MemBuf *memory;
    Surface(uint32_t id, uint64_t sz) : sid(id), memory(surfaceMemoryGet(sz)) {{
        gLiveSurfaces.fetch_add(1, std::memory_order_relaxed);
    }}
    ~Surface() {{
        assert(tl_surface_lock_depth == 0);
        assert(tl_kept_lock_depth == 0);
        gSurfacesReleasedOutside.fetch_add(1, std::memory_order_relaxed);
        surfaceMemoryBack(memory);
        gLiveSurfaces.fetch_sub(1, std::memory_order_relaxed);
    }}
}};

constexpr uint32_t TABLE_SZ = 64;
Surface *gTable[TABLE_SZ] = {{nullptr}};

Surface *surfaceUnholdDeferredLocked(Surface *s) {{
    assert(tl_surface_lock_depth == 1);
    assert(s->holders > 0);
    if (--s->holders == 0) {{
        if (s->sid < TABLE_SZ && gTable[s->sid] == s) {{
            gTable[s->sid] = nullptr;
        }}
        return s;
    }}
    return nullptr;
}}

struct ClientRef {{
    Surface *s;
    MemMap *map;
}};

struct Client {{
    std::vector<ClientRef> refs;

    ClientRef *findRefLocked(uint32_t sid) {{
        for (auto &r : refs) {{
            if (r.s->sid == sid) return &r;
        }}
        return nullptr;
    }}

    void createAndAttach(uint32_t sid, uint64_t sz) {{
        Surface *s = new Surface(sid, sz);
        Surface *replaced = nullptr;
        {{
            std::lock_guard<std::mutex> lk(gSurfaceLock);
            tl_surface_lock_depth++;
            if (gTable[sid] != nullptr) {{
                replaced = surfaceUnholdDeferredLocked(gTable[sid]);
                if (gTable[sid] != nullptr) {{
                    /* old sid still held elsewhere; overwrite table slot */
                    gTable[sid] = nullptr;
                }}
            }}
            gTable[sid] = s;
            s->holders++; /* table + creator */
            tl_surface_lock_depth--;
        }}
        delete replaced;

        /* W22-S2: map outside gSurfaceLock */
        MemMap *m = new MemMap(sid);
        Surface *deadCreate = nullptr;
        {{
            std::lock_guard<std::mutex> lk(gSurfaceLock);
            tl_surface_lock_depth++;
            ClientRef *ex = findRefLocked(sid);
            if (ex == nullptr) {{
                refs.push_back(ClientRef{{s, m}});
                s->holders++;
                m = nullptr;
            }}
            deadCreate = surfaceUnholdDeferredLocked(s);
            tl_surface_lock_depth--;
        }}
        delete m;
        delete deadCreate;
    }}

    void lookup(uint32_t sid) {{
        Surface *s = nullptr;
        {{
            std::lock_guard<std::mutex> lk(gSurfaceLock);
            tl_surface_lock_depth++;
            if (findRefLocked(sid) != nullptr) {{
                tl_surface_lock_depth--;
                return;
            }}
            if (gTable[sid] != nullptr) {{
                s = gTable[sid];
                s->holders++;
            }}
            tl_surface_lock_depth--;
        }}
        if (!s) return;
        MemMap *m = new MemMap(sid);
        Surface *deadHold = nullptr;
        {{
            std::lock_guard<std::mutex> lk(gSurfaceLock);
            tl_surface_lock_depth++;
            if (findRefLocked(sid) == nullptr) {{
                refs.push_back(ClientRef{{s, m}});
                s->holders++;
                m = nullptr;
            }}
            deadHold = surfaceUnholdDeferredLocked(s);
            tl_surface_lock_depth--;
        }}
        delete m;
        delete deadHold;
    }}

    void releaseOne(uint32_t sid) {{
        MemMap *m = nullptr;
        Surface *dead = nullptr;
        {{
            std::lock_guard<std::mutex> lk(gSurfaceLock);
            tl_surface_lock_depth++;
            for (size_t i = 0; i < refs.size(); i++) {{
                if (refs[i].s->sid == sid) {{
                    m = refs[i].map;
                    Surface *s = refs[i].s;
                    refs[i] = refs.back();
                    refs.pop_back();
                    dead = surfaceUnholdDeferredLocked(s);
                    break;
                }}
            }}
            tl_surface_lock_depth--;
        }}
        delete m;
        delete dead;
    }}

    void drainAll() {{
        struct Item {{ MemMap *m; Surface *d; }} batch[16];
        uint32_t cnt = 0;
        do {{
            cnt = 0;
            {{
                std::lock_guard<std::mutex> lk(gSurfaceLock);
                tl_surface_lock_depth++;
                while (!refs.empty() && cnt < 16u) {{
                    ClientRef r = refs.back();
                    refs.pop_back();
                    batch[cnt].m = r.map;
                    batch[cnt].d = surfaceUnholdDeferredLocked(r.s);
                    cnt++;
                }}
                tl_surface_lock_depth--;
            }}
            for (uint32_t i = 0; i < cnt; i++) {{
                delete batch[i].m;
                delete batch[i].d;
            }}
        }} while (cnt == 16u);
    }}
}};

void backgroundClearPass() {{
    bool dark = gPanelDark.load(std::memory_order_acquire);
    uint64_t budget = dark ? DARK_BUDGET : BRIGHT_BUDGET;
    MemBuf *evicted[SURFACE_KEPT];
    uint32_t evCount = 0;
    {{
        std::lock_guard<std::mutex> lk(gSurfaceKeptLock);
        tl_kept_lock_depth++;
        assert(tl_surface_lock_depth == 0);
        gClearArmed = false;
        gClearArmedDark = false;
        for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
            if (gKept[i].memory && !gKept[i].busy) {{
                gKept[i].clear = true;
            }}
        }}
        for (;;) {{
            uint64_t tot = 0;
            int vic = -1;
            for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
                if (!gKept[i].memory) continue;
                tot += gKept[i].memory->cap;
                if (!gKept[i].busy && (vic < 0 || gKept[i].since < gKept[vic].since)) vic = (int)i;
            }}
            if (tot <= budget || vic < 0 || evCount >= SURFACE_KEPT) break;
            evicted[evCount++] = gKept[vic].memory;
            gKept[vic].memory = nullptr;
            gKept[vic].clear = false;
            gKept[vic].since = 0;
        }}
        /* Verify budget strictly respected when no busy slot blocks trim */
        uint64_t finalTot = 0;
        for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
            if (gKept[i].memory) finalTot += gKept[i].memory->cap;
        }}
        assert(finalTot <= budget);
        tl_kept_lock_depth--;
    }}
    for (uint32_t i = 0; i < evCount; i++) {{
        delete evicted[i];
    }}
}}

void drainKeptPoolAtEnd() {{
    MemBuf *evicted[SURFACE_KEPT];
    uint32_t evCount = 0;
    {{
        std::lock_guard<std::mutex> lk(gSurfaceKeptLock);
        for (uint32_t i = 0; i < SURFACE_KEPT; i++) {{
            if (gKept[i].memory) {{
                evicted[evCount++] = gKept[i].memory;
                gKept[i].memory = nullptr;
            }}
        }}
    }}
    for (uint32_t i = 0; i < evCount; i++) delete evicted[i];
}}

}} // namespace

int main() {{
    std::atomic<bool> stop{{false}};
    Client cBackboard, cCamera, cSpring;

    std::thread t1([&]() {{
        for (uint32_t i = 0; i < 4000; i++) {{
            uint32_t sid = 1u + (i % 16u);
            cBackboard.createAndAttach(sid, 14ull * MB);
            if ((i & 3u) == 0u) cBackboard.releaseOne(sid);
            if ((i & 31u) == 31u) cBackboard.drainAll();
        }}
        cBackboard.drainAll();
    }});

    std::thread t2([&]() {{
        for (uint32_t i = 0; i < 4000; i++) {{
            uint32_t sid = 17u + (i % 16u);
            uint64_t sz = (i & 1u) ? (18ull * MB) : (24ull * MB);
            cCamera.createAndAttach(sid, sz);
            cCamera.lookup(1u + (i % 16u));
            if ((i & 1u) == 0u) cCamera.releaseOne(sid);
            if ((i & 31u) == 31u) cCamera.drainAll();
        }}
        cCamera.drainAll();
    }});

    std::thread t3([&]() {{
        for (uint32_t i = 0; i < 6000; i++) {{
            uint32_t sid = 1u + (i % 32u);
            cSpring.lookup(sid);
            if ((i & 3u) == 0u) cSpring.releaseOne(sid);
            if ((i & 63u) == 63u) cSpring.drainAll();
        }}
        cSpring.drainAll();
    }});

    std::thread t4([&]() {{
        uint32_t step = 0;
        while (!stop.load(std::memory_order_acquire)) {{
            gPanelDark.store((step & 3u) == 3u, std::memory_order_release);
            backgroundClearPass();
            step++;
            std::this_thread::yield();
        }}
    }});

    t1.join();
    t2.join();
    t3.join();
    stop.store(true, std::memory_order_release);
    t4.join();

    /* Drop remaining table holds outside gSurfaceLock */
    for (uint32_t i = 0; i < TABLE_SZ; i++) {{
        Surface *dead = nullptr;
        {{
            std::lock_guard<std::mutex> lk(gSurfaceLock);
            tl_surface_lock_depth++;
            if (gTable[i] != nullptr) {{
                dead = surfaceUnholdDeferredLocked(gTable[i]);
            }}
            tl_surface_lock_depth--;
        }}
        delete dead;
    }}
    drainKeptPoolAtEnd();

    assert(gLiveMaps.load() == 0);
    assert(gLiveSurfaces.load() == 0);
    assert(gLiveBuffers.load() == 0);
    assert(gMapsCreatedOutside.load() > 0 && gMapsCreatedOutside.load() == gMapsReleasedOutside.load());
    assert(gSurfacesReleasedOutside.load() >= 8000);
    assert(gPoolHits.load() > 100);
    assert(gTimerCoalesced.load() > 100);

    std::printf(
        "GATE3_W22_CPP_CONCURRENCY_PASS maps_out=%llu surf_out=%llu pool_hits=%llu timer_arms=%llu coalesced=%llu\\n",
        (unsigned long long)gMapsCreatedOutside.load(),
        (unsigned long long)gSurfacesReleasedOutside.load(),
        (unsigned long long)gPoolHits.load(),
        (unsigned long long)gTimerArms.load(),
        (unsigned long long)gTimerCoalesced.load());
    return 0;
}}
"""
    compilers = find_compilers(("clang++", "g++"))
    assert compilers, "Need clang++/g++ for Gate 3"
    with tempfile.TemporaryDirectory(prefix="gpu_w22_g3_") as td:
        src_p = Path(td) / "g3.cpp"
        src_p.write_text(cpp_src, encoding="utf-8", newline="\n")
        for cxx in compilers:
            for san_label, san_flag in (("ASan+UBSan", "address,undefined"), ("TSan", "thread")):
                bin_p = Path(td) / f"g3_{Path(cxx).name}_{san_label.replace('+', '_')}"
                cmd = [
                    cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                    f"-fsanitize={san_flag}", "-fno-omit-frame-pointer",
                    str(src_p), "-o", str(bin_p),
                ]
                c = subprocess.run(cmd, capture_output=True, text=True)
                assert c.returncode == 0, f"{cxx} ({san_label}) compile failed:\n{c.stdout}\n{c.stderr}"
                env = dict(
                    os.environ,
                    ASAN_OPTIONS="detect_leaks=0:halt_on_error=1",
                    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
                    TSAN_OPTIONS="halt_on_error=1",
                )
                r = run_with_no_aslr([str(bin_p)], env)
                assert r.returncode == 0 and "GATE3_W22_CPP_CONCURRENCY_PASS" in r.stdout, (
                    f"{cxx} ({san_label}) run failed:\n{r.stdout}\n{r.stderr}"
                )
                print(f"[PASS] Gate 3 ({Path(cxx).name} {san_label}): {r.stdout.strip()}")


def gate4_verify_gpu_live_w22() -> None:
    sys.path.insert(0, str(VGL_PY.parent))
    import verify_gpu_live as vgl  # type: ignore

    base = vgl._make_snapshot_bundle(wave_tag="G26-v58")

    def live_w21(cmd: str) -> str:
        if cmd == vgl.READONLY_SYSCTL_CMD:
            return (
                "hw.nx789j_gpu_stats: ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=0 bus_kbps=0 "
                "busy_us=10756037 submits_r0=5242 submits_r1=103 preempts=138 scratch_nc=1 ring_flushes=0 "
                "slumber=1 idle_bw=1 ring_nc=1 rec_nc=1 nc_sub=5345 pre_wakes=174 rclm=0/192 pre_flt=0 "
                "slumber_bus_kbps=0 sl_bw_blk=0 in_pre=0 sm_step=17 wk_coal=1399\x00\n"
                "hw.nx789j_fan_stats: soc_dc=412 batt_dc=335 rpm=0\x00\n"
                "kern.bootsessionuuid: 99B4E210-1234-4567-89AB-000000000021\n[exit=0]\n"
            )
        if cmd == vgl.READONLY_PRIME_CMD:
            return base["prime"] + "[exit=0]\n"
        if cmd == vgl.READONLY_LOG_CMD:
            return (
                "[installed-bundle] G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58\n"
                f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n[exit=0]\n"
            )
        if cmd == vgl.READONLY_PS_CMD:
            return "25 /usr/libexec/backboardd\n11 /System/Library/CoreServices/SpringBoard.app/SpringBoard\n"
        if cmd == vgl.READONLY_CRASH_CMD:
            return "[exit=0]\n"
        raise AssertionError(f"Unexpected cmd: {cmd}")

    r = vgl.run_com7_live(
        "COM7", None, "healthy-g22", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 10, transport_fn=live_w21
    )
    assert r["verdict"] == "PASS" and r["warnings"] == [] and r["rm_telemetry_scope"] == "com6_console_only", r
    print(f"[PASS] Gate 4: verify_gpu_live Wave 22 COM7 live replay -> verdict=PASS warnings=0 checks={r['checks_passed']}/{r['checks_failed']}")


def main() -> int:
    print("=== NX789J GPU & MiniIOSurface Wave 22 Host Verification Suite ===")
    gate1_static_and_lock_contracts()
    gate2_dual_compiler_c_unit_and_fuzz()
    gate3_dual_compiler_cpp_tsan_stress()
    gate4_verify_gpu_live_w22()
    print("ALL_GPU_W22_SURFACE_LOCK_LATENCY_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
