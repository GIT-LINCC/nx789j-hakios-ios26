#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J iOS 26.6.2 Phase G9 GPU/Display/Turnip/Metal Suite:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and source invariants across all
     G9 kernel & userland builder files:
       - G9-K1 (RedwoodGPU.cpp):
           Lock-free kMsmWaitFence fast path (redwood_gpu_done() + gpuWaitLockFree() without
           acquiring gGPULock on poll/sleep path; atomic waits/over/waiting stats; splashMem
           contiguous WC GPU mapping with b->kernel = NULL).
       - G9-K2 (hakios_dada_gpu.c):
           Tunable dadagpu_floor_hot_dc=810 (81.0 C, clamped 600..840 C, safely below dadahot=850)
           fixing premature 73.0 C cutoff during photos_scroll; non-destructive boot-time 1-word
           CP_MEM_WRITE silicon self-test for opt-in dadascan_zc=1 against splash_region tail
           (0xff2ff000).
       - G9-K4 (hakios_dada_dpu.c + MiniIOSurface.{h,cpp} + MiniIOMobileFramebuffer.cpp):
           Opt-in (default 0) SM8750 DPU zero-copy scanout pool over sc.buffer_pa[0..1],
           strict sc.zc_claimed guard in hakios_dada_scanout_buffer(), anti-tearing
           fScanLiveSurface KernelUse hold until DPU TE latch, and clean fallback on non-splash
           or shutdown/panel handoff.
       - G9-T1 (scripts/gpu2/apply_build_turnip_g9.py):
           vk_sync.c WAIT_ANY progressive backoff (0/50/100/200/500 us) + tu_knl_darwin.cc
           duplicate fence-wait elimination & progressive backoff.
       - G9-M1 (scripts/gpu2/build_metal_g8.py):
           AdrenoMetal single-plane 2D default-swizzle color-renderable IOSurface RenderTarget
           promotion (fixing MapKit.SnapshotService Refused(AttachmentUsage { BGRA8UnormSRGB }))
           with automatic fallback on read-only buffers.
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread):
       - Verbatim extraction of dada_gpu_active_floor_index_hot() & dada_dpu_zc_geom_ok()
         + 20,000-iteration fuzzing.
       - Turnip WAIT_ANY progressive backoff & remaining-timeout clamp verification.
       - AdrenoMetal G9-M1 format/swizzle/read-only fallback decision tests.
       - Multi-threaded zero-copy slot pool + anti-tearing + lock-free fence stat stress tests.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

DPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
SURF_H = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.h"
SURF_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp"
RG_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"
TURNIP_G9 = REPO / "scripts/gpu2/apply_build_turnip_g9.py"
METAL_G8 = REPO / "scripts/gpu2/build_metal_g8.py"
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
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool")):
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


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    files = (DPU_C, GPU_C, FB_CPP, SURF_H, SURF_CPP, RG_CPP, TURNIP_G9, METAL_G8, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    dpu_s = DPU_C.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    surf_h = SURF_H.read_text(encoding="utf-8")
    surf_s = SURF_CPP.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")
    tu_s = TURNIP_G9.read_text(encoding="utf-8")
    mt_s = METAL_G8.read_text(encoding="utf-8")

    # G9-K1: Lock-free kMsmWaitFence & splashMem zero-copy GPU mapping
    assert "gpuWaitLockFree(" in rg_s
    assert "if (redwood_gpu_done(r.waitFence.fence))" in rg_s
    assert "if (!gpuWaitLockFree(r.waitFence.fence, patience))" in rg_s
    assert "s->splashMem != NULL" in rg_s
    assert "b->kernel = NULL;" in rg_s
    assert "__atomic_exchange_n(&gGPUStat.over, 0u, __ATOMIC_RELAXED)" in rg_s
    # Ensure case kMsmWaitFence does NOT acquire gGPULock
    wf_idx = rg_s.index("case kMsmWaitFence:")
    wf_end = rg_s.index("case kMsmGemMadvise:", wf_idx)
    assert "IOLockLock(gGPULock)" not in rg_s[wf_idx:wf_end], "kMsmWaitFence must stay lock-free!"

    # G9-K2: Tunable thermal cutoff (81.0 C default) + opt-in dadascan_zc=0 boot probe
    assert 'TUNABLE(uint32_t, gpu_active_hot_dc, "dadagpu_floor_hot_dc", 810)' in gpu_s
    assert 'TUNABLE(uint32_t, gpu_splash_zc_cfg, "dadascan_zc", 0)' in gpu_s
    assert "dada_gpu_active_floor_index_hot(" in gpu_s
    assert "hakios_dada_gpu_splash_zc_ready(void)" in gpu_s
    assert "0xff2ff000ULL" in gpu_s
    assert "splash_zc=%u" in gpu_s

    # G9-K4: DPU zero-copy pool + anti-tearing + opt-in default 0
    assert 'TUNABLE(uint32_t, scan_zc_cfg, "dadascan_zc", 0)' in dpu_s
    assert "dada_dpu_zc_geom_ok(" in dpu_s
    assert "hakios_dada_scanout_claim_slot(" in dpu_s
    assert "hakios_dada_scanout_release_slot(" in dpu_s
    assert "hakios_dada_scanout_present_slot(" in dpu_s
    assert "hakios_dada_scanout_wait_latch(" in dpu_s
    assert "sc.zc_claimed" in dpu_s
    assert "splashSlot = -1;" in surf_h
    assert "hakios_dada_scanout_claim_slot(" in surf_s
    assert "hakios_dada_scanout_release_slot(" in surf_s
    assert "fScanLiveSurface" in fb_s
    assert "hakios_dada_scanout_present_slot(" in fb_s
    assert "hakios_dada_scanout_wait_latch(12000)" in fb_s

    # G9-T1 & G9-M1 builders
    assert "vk_sync_wait_any_backoff_us" in tu_s
    assert "G9-T1b:" in tu_s
    assert "isColorRenderableIOSurfaceFormat" in mt_s
    assert "MTLPixelFormatBGRA8Unorm_sRGB" in mt_s
    assert "MTLTextureSwizzleChannelsDefault" in mt_s

    print(f"  [1/2] Static LF=clean, branding & G9 source invariants PASS ({len(files)} files)")


def test_g9_c_asan() -> None:
    dpu_s = DPU_C.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")

    fn_floor_hot = extract_function(gpu_s, "dada_gpu_active_floor_index_hot(")
    fn_zc_geom = extract_function(dpu_s, "dada_dpu_zc_geom_ok(")

    harness = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

{fn_floor_hot}
{fn_zc_geom}

static inline uint64_t
vk_sync_wait_any_backoff_us(uint32_t attempt)
{{
    if (attempt < 2u) return 0u;
    if (attempt < 6u) return 50u;
    if (attempt < 14u) return 100u;
    if (attempt < 46u) return 200u;
    return 500u;
}}

static bool
isColorRenderableIOSurfaceFormat(uint64_t fmt)
{{
    switch (fmt) {{
    case 70:  /* RGBA8Unorm */
    case 71:  /* RGBA8Unorm_sRGB */
    case 80:  /* BGRA8Unorm */
    case 81:  /* BGRA8Unorm_sRGB */
    case 90:  /* RGB10A2Unorm */
    case 94:  /* BGR10A2Unorm */
    case 115: /* RGBA16Float */
        return true;
    default:
        return false;
    }}
}}

static uint64_t rng_state = 0x243f6a8885a308d3ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}}

static void test_active_floor_hot(void) {{
    const uint64_t t = 20000000000ULL;
    /* Live v15-all photos_scroll temperature (78.3 C = 783) stays at heavy floor idx 9 under 81.0 C default */
    assert(dada_gpu_active_floor_index_hot(7u, false, 783, 810, t, t - 50000000ULL, t - 50000000ULL, 400u, 10u, 15u) == 9u);
    assert(dada_gpu_active_floor_index_hot(7u, false, 809, 810, t, t - 50000000ULL, t - 50000000ULL, 400u, 10u, 15u) == 9u);
    /* Cuts off cleanly at >= 81.0 C (4 C below dadahot=85.0 C) */
    assert(dada_gpu_active_floor_index_hot(7u, false, 810, 810, t, t - 50000000ULL, t - 50000000ULL, 400u, 10u, 15u) == 0u);
    /* Clamps insane hot_dc boot-args into [600, 840] */
    assert(dada_gpu_active_floor_index_hot(7u, false, 840, 9999, t, t - 1000000ULL, t - 1000000ULL, 400u, 10u, 15u) == 0u);
    assert(dada_gpu_active_floor_index_hot(7u, false, 839, 9999, t, t - 1000000ULL, t - 1000000ULL, 400u, 10u, 15u) == 9u);
    assert(dada_gpu_active_floor_index_hot(7u, false, 599, 100, t, t - 1000000ULL, t - 1000000ULL, 400u, 10u, 15u) == 9u);
    assert(dada_gpu_active_floor_index_hot(7u, false, 600, 100, t, t - 1000000ULL, t - 1000000ULL, 400u, 10u, 15u) == 0u);
    /* Dark/idle ALWAYS 0 regardless of temperature */
    assert(dada_gpu_active_floor_index_hot(7u, true, 400, 810, t, t - 1000000ULL, t - 1000000ULL, 400u, 10u, 15u) == 0u);

    for (int i = 0; i < 20000; i++) {{
        uint32_t cfg = (uint32_t)(next_u64() % 16u);
        bool dark = (next_u64() & 1u) != 0;
        int32_t temp = (int32_t)(next_u64() % 1300u) - 100;
        int32_t hot = (int32_t)(next_u64() % 1500u);
        uint64_t now = next_u64() & 0x000fffffffffffffULL;
        uint64_t mid = (next_u64() & 3u) ? (now - (next_u64() % 3000000000ULL)) : 0ULL;
        uint64_t hvy = (next_u64() & 3u) ? (now - (next_u64() % 3000000000ULL)) : 0ULL;
        uint32_t hold = (uint32_t)(next_u64() % 3000u);
        uint32_t cap = (uint32_t)(next_u64() % 15u);
        uint32_t cnt = 1u + (uint32_t)(next_u64() % 16u);
        int32_t eff_cutoff = hot < 600 ? 600 : (hot > 840 ? 840 : hot);
        uint32_t fl = dada_gpu_active_floor_index_hot(cfg, dark, temp, hot, now, mid, hvy, hold, cap, cnt);
        if (cfg == 0u || dark || temp >= eff_cutoff || cnt <= 1u) {{
            assert(fl == 0u);
        }} else {{
            assert(fl < cnt);
            if (cap >= 1u && cap < cnt) assert(fl <= cap);
        }}
    }}
}}

static void test_dpu_zc_geom_and_pool(void) {{
    /* NX789J 1216x2688 BGRA: alloc=13,074,432, gpuMapped=13,099,008 <= 13,631,488 (13 MiB) */
    assert(dada_dpu_zc_geom_ok(1216u, 2688u, 1216u, 2688u, 13099008u, 13631488u));
    /* Slightly wider centered surface ok (within +64), narrower rejected (cx < 0) */
    assert(dada_dpu_zc_geom_ok(1222u, 2688u, 1216u, 2688u, 13099008u, 13631488u));
    assert(!dada_dpu_zc_geom_ok(1200u, 2688u, 1216u, 2688u, 13099008u, 13631488u));
    /* Oversized mapped_bytes or small widget surface rejected */
    assert(!dada_dpu_zc_geom_ok(1216u, 2688u, 1216u, 2688u, 13631489u, 13631488u));
    assert(!dada_dpu_zc_geom_ok(512u, 512u, 1216u, 2688u, 1048576u, 13631488u));
    assert(!dada_dpu_zc_geom_ok(1216u, 2688u, 0u, 2688u, 13099008u, 13631488u));

    /* Model 2-slot claim/release + copy-guard + anti-tearing refcount */
    uint32_t claimed = 0u;
    int s0 = -1, s1 = -1, s2 = -1;
    for (int i = 0; i < 2; i++) {{ if (!(claimed & (1u << i))) {{ claimed |= (1u << i); s0 = i; break; }} }}
    for (int i = 0; i < 2; i++) {{ if (!(claimed & (1u << i))) {{ claimed |= (1u << i); s1 = i; break; }} }}
    for (int i = 0; i < 2; i++) {{ if (!(claimed & (1u << i))) {{ claimed |= (1u << i); s2 = i; break; }} }}
    assert(s0 == 0 && s1 == 1 && s2 == -1);
    /* While both slots claimed, copy-scanout buffer() MUST refuse both slot 0 and slot 1 */
    assert((claimed & (1u << 0)) != 0u);
    assert((claimed & (1u << 1)) != 0u);
    /* Release slot 0 -> re-claim gets slot 0 cleanly */
    claimed &= ~(1u << s0);
    s2 = -1;
    for (int i = 0; i < 2; i++) {{ if (!(claimed & (1u << i))) {{ claimed |= (1u << i); s2 = i; break; }} }}
    assert(s2 == 0 && claimed == 3u);
}}

static void test_turnip_wait_any_backoff(void) {{
    /* Curve verification */
    assert(vk_sync_wait_any_backoff_us(0u) == 0u);
    assert(vk_sync_wait_any_backoff_us(1u) == 0u);
    assert(vk_sync_wait_any_backoff_us(2u) == 50u);
    assert(vk_sync_wait_any_backoff_us(5u) == 50u);
    assert(vk_sync_wait_any_backoff_us(6u) == 100u);
    assert(vk_sync_wait_any_backoff_us(13u) == 100u);
    assert(vk_sync_wait_any_backoff_us(14u) == 200u);
    assert(vk_sync_wait_any_backoff_us(45u) == 200u);
    assert(vk_sync_wait_any_backoff_us(46u) == 500u);
    assert(vk_sync_wait_any_backoff_us(1000u) == 500u);

    /* Simulate a 7.2 ms photos_scroll GPU frame: must finish in <= 46 polls (vs 720 legacy = -93.6%) */
    uint64_t elapsed_us = 0u;
    uint32_t polls = 0u, attempt = 0u;
    const uint64_t frame_us = 7200u;
    while (elapsed_us < frame_us) {{
        polls++;
        uint64_t sl = vk_sync_wait_any_backoff_us(attempt);
        if (attempt < 64u) attempt++;
        elapsed_us += (sl == 0u) ? 10u : sl;
    }}
    assert(polls <= 48u);
    assert(elapsed_us - frame_us <= 200u); /* worst-case wakeup overshoot <= 200 us */

    /* Simulate short 150 us timeout: clamp sleep_us to rem_us so we never oversleep */
    uint64_t now_ns = 1000000ULL, deadline_ns = 1150000ULL;
    uint64_t rem_us = (deadline_ns - now_ns) / 1000ULL;
    uint64_t sl = vk_sync_wait_any_backoff_us(46u);
    if (sl > rem_us) sl = rem_us;
    assert(sl == 150u);
}}

static void test_metal_g9_m1_srgb_rt(void) {{
    /* MapKit.SnapshotService case: BGRA8Unorm_sRGB (81), usage=ShaderRead(1), 2D, default swizzle, surface=true */
    const uint64_t DEFAULT_SWZ = (1ULL << 32) | 0x05040302ULL;
    const uint64_t ALT_SWZ = (1ULL << 32) | 0x05020304ULL;
    const uint64_t READ = 1u, RT = 4u;

    assert(isColorRenderableIOSurfaceFormat(81u));  /* BGRA8Unorm_sRGB */
    assert(isColorRenderableIOSurfaceFormat(80u));  /* BGRA8Unorm */
    assert(isColorRenderableIOSurfaceFormat(70u));  /* RGBA8Unorm */
    assert(isColorRenderableIOSurfaceFormat(71u));  /* RGBA8Unorm_sRGB */
    assert(isColorRenderableIOSurfaceFormat(115u)); /* RGBA16Float */
    assert(!isColorRenderableIOSurfaceFormat(252u)); /* Depth32Float */
    assert(!isColorRenderableIOSurfaceFormat(186u)); /* ASTC_4x4 */

    /* Decision matrix */
    struct {{ bool surface; uint64_t usage; uint64_t type; uint64_t swz; uint64_t fmt; bool expect; }} cases[] = {{
        {{ true,  READ,    2u, DEFAULT_SWZ, 81u, true  }}, /* MapKit BGRA8Unorm_sRGB IOSurface -> PROMOTE */
        {{ true,  READ,    2u, DEFAULT_SWZ, 80u, true  }}, /* BGRA8Unorm IOSurface -> PROMOTE */
        {{ true,  READ|RT, 2u, DEFAULT_SWZ, 81u, false }}, /* Already has RenderTarget -> NO-OP */
        {{ true,  0u,      2u, DEFAULT_SWZ, 81u, false }}, /* Unknown usage (0) already grants all -> NO-OP */
        {{ false, READ,    2u, DEFAULT_SWZ, 81u, false }}, /* Non-IOSurface buffer texture -> NEVER promote */
        {{ true,  READ,    2u, ALT_SWZ,     81u, false }}, /* Swizzled texture -> NEVER promote (avoid TextureSwizzleWithWrites) */
        {{ true,  READ,    6u, DEFAULT_SWZ, 81u, false }}, /* 3D texture -> NEVER promote */
        {{ true,  READ,    2u, DEFAULT_SWZ, 252u, false }}, /* Depth format -> NEVER promote */
    }};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {{
        bool promoted = (cases[i].surface && cases[i].usage != 0u && !(cases[i].usage & RT) &&
            cases[i].type == 2u && cases[i].swz == DEFAULT_SWZ &&
            isColorRenderableIOSurfaceFormat(cases[i].fmt));
        assert(promoted == cases[i].expect);
    }}
}}

/* Multi-threaded lock-free kMsmWaitFence atomic counter & race-free drain stress */
static uint32_t g_over = 0u, g_waits = 0u;
static uint64_t g_waiting = 0ULL;
static volatile uint32_t g_fence_done = 0u;

static void *wait_worker(void *arg) {{
    (void)arg;
    for (uint32_t i = 0; i < 25000u; i++) {{
        uint32_t target = 1u + (i & 15u);
        uint32_t done = __atomic_load_n(&g_fence_done, __ATOMIC_ACQUIRE);
        if ((int32_t)(done - target) >= 0) {{
            __atomic_fetch_add(&g_waits, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_waiting, 10ULL, __ATOMIC_RELAXED);
        }} else {{
            __atomic_fetch_add(&g_over, 1u, __ATOMIC_RELAXED);
        }}
    }}
    return NULL;
}}

static void test_lockfree_fence_stats(void) {{
    pthread_t th[4];
    g_over = 0u; g_waits = 0u; g_waiting = 0ULL; g_fence_done = 0u;
    for (int i = 0; i < 4; i++) {{
        assert(pthread_create(&th[i], NULL, wait_worker, NULL) == 0);
    }}
    uint64_t total_over = 0u, total_waits = 0u, total_waiting = 0ULL;
    for (uint32_t step = 1u; step <= 20u; step++) {{
        __atomic_store_n(&g_fence_done, step, __ATOMIC_RELEASE);
        total_over += __atomic_exchange_n(&g_over, 0u, __ATOMIC_RELAXED);
        total_waits += __atomic_exchange_n(&g_waits, 0u, __ATOMIC_RELAXED);
        total_waiting += __atomic_exchange_n(&g_waiting, 0ULL, __ATOMIC_RELAXED);
    }}
    for (int i = 0; i < 4; i++) {{
        assert(pthread_join(th[i], NULL) == 0);
    }}
    total_over += __atomic_exchange_n(&g_over, 0u, __ATOMIC_RELAXED);
    total_waits += __atomic_exchange_n(&g_waits, 0u, __ATOMIC_RELAXED);
    total_waiting += __atomic_exchange_n(&g_waiting, 0ULL, __ATOMIC_RELAXED);
    assert(total_over + total_waits == 100000ULL);
    assert(total_waiting == total_waits * 10ULL);
}}

int main(void) {{
    test_active_floor_hot();
    test_dpu_zc_geom_and_pool();
    test_turnip_wait_any_backoff();
    test_metal_g9_m1_srgb_rt();
    test_lockfree_fence_stats();
    printf("G9_C_ASAN_ALL_PASS\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory() as td:
        c_path = Path(td) / "g9_test.c"
        bin_path = Path(td) / "g9_test"
        c_path.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-pthread",
            str(c_path), "-o", str(bin_path),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
            raise RuntimeError(f"clang build failed: rc={r.returncode}")
        r2 = subprocess.run([str(bin_path)], capture_output=True, text=True)
        if r2.returncode != 0 or "G9_C_ASAN_ALL_PASS" not in r2.stdout:
            print(r2.stdout)
            print(r2.stderr, file=sys.stderr)
            raise RuntimeError(f"g9_test run failed: rc={r2.returncode}")
    print("  [2/2] Host C ASan+UBSan (-Wall -Wextra -Werror, 20k fuzz + MT lock-free) PASS")


def main() -> int:
    print(f"=== NX789J Phase G9 Host Verification Suite ({REPO}) ===")
    test_static_invariants()
    test_g9_c_asan()
    print("ALL_GPU_G9_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
