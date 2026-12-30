#!/usr/bin/env python3
"""Host ASan+UBSan & Python verification suite for NX789J iOS 26.6.2 Wave-7 / v20 Optimizations:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and v20 source invariants across:
       - P0-1: hakios_dada_cpu.c (default profile=1: Perf 3.07G / Prime 3.53G, 90/83/98 C smooth
               thermal step-down, dadacpu_profile= A/B boot-arg override)
       - P0-2: hakios_dada_wlan.c (active-touch unjoined wildcard scan coalesce 15s -> 45s)
       - P0-3a: scripts/pack/sysopt_rootfs_patch.py (com.apple.deviceaccessd ActiveSoft=32, InactiveHard=24)
       - P0-3b: userland/inject_chrono26.c (surgical chronod-only ExtensionFoundation guard for
                exact "com.apple.Home.HomeWidget" with REDWOOD_CHRONO_ALLOW_HOME_LOCKSCREEN=1 opt-out)
       - P0-4: hakios_dada_dpu.c (3-slot ZC reclaiming 0xfc800000 with #601/#602 guardrails:
               fixed order [0xfd500000, 0xfe200000, 0xfc800000], slot 2 forbidden while on_panel ||
               !boot_fb_free, Normal-NC range 0xfc800000..0xfef00000 preserving 4 MiB GPU probe tail,
               skip self-aliasing scanout_end copy when shown == boot_fb_pa, atomic sc.pending/on_panel)
               + MiniIOMobileFramebuffer.cpp (dadascan_zc_pipe=1 async pri-85 latchReaper + drainScanRetire)
       - P1-1: MiniIOMobileFramebuffer.cpp (companion active-touch frame intervals histogram <=1.2 s)
               + scripts/host/sim_daily_touch.py (HOME_ENSURE_BATCH pre-Cycle-1 unlock guard +
                 active-touch & ZC flip/latch/pipe_wait/fallback report parser)
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Verbatim extraction of production pure helpers from hakios_dada_cpu.c, hakios_dada_wlan.c,
         hakios_dada_dpu.c, MiniIOMobileFramebuffer.cpp, and userland/inject_chrono26.c
       - 2,000-frame pipelined 3-slot ZC + latchReaper surface-refcount state machine simulation
         proving 0 tearing, 0 UAF, 0 double-drop, 0 leaked kernelUse refs.
  3. Python verification of sysopt_rootfs_patch.py (deviceaccessd V53) and sim_daily_touch.py --dry-run.
"""
from __future__ import annotations

import plistlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
WLAN_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
DPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
CHRONO_C = REPO / "userland/inject_chrono26.c"
ROOTFS_PATCH_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"
SIM_TOUCH_PY = REPO / "scripts/host/sim_daily_touch.py"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
SELF_PATH = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    files = (CPU_C, WLAN_C, DPU_C, FB_CPP, CHRONO_C, ROOTFS_PATCH_PY, SIM_TOUCH_PY, PACK_PY, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != PACK_PY:
            assert forbidden not in raw.lower(), f"forbidden token in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    dpu_s = DPU_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    chrono_s = CHRONO_C.read_text(encoding="utf-8")
    patch_s = ROOTFS_PATCH_PY.read_text(encoding="utf-8")
    sim_s = SIM_TOUCH_PY.read_text(encoding="utf-8")
    pack_s = PACK_PY.read_text(encoding="utf-8")

    # P0-1: default CPU profile=1 + dadacpu_profile= boot-arg + legacy symbol contract + v21 boost defaults
    assert "static volatile int      g_cpu_profile;" in cpu_s
    assert 'PE_parse_boot_argn("dadacpu_profile"' in cpu_s
    assert "dada_cpu_default_boot_profile(" in cpu_s
    assert "touch_boost_ms = 1500, gpu_boost = 10;" in cpu_s

    # P0-2 / v21 P0-3: 180s continuous-touch Wi-Fi scan coalescing
    assert "return 180000u;" in wlan_s

    # P0-3a: com.apple.deviceaccessd Jetsam V53 budget
    assert '"com.apple.deviceaccessd"' in patch_s
    assert '"com.apple.deviceaccessd"' in pack_s

    # P0-3b: HomeWidgetLockScreen guard in inject_chrono26.c + wired in pack_t155_full_platform.py
    assert 'RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID "com.apple.Home.HomeWidget"' in chrono_s
    assert "REDWOOD_CHRONO_ALLOW_HOME_LOCKSCREEN" in chrono_s
    assert "_EXExtensionProcess" in chrono_s and "_EXQueryResult" in chrono_s and "_EXQuery" in chrono_s
    assert "libredwood26_chrono.dylib" in pack_s

    # P0-4 + v21 P0-1: 3-slot zero-copy DPU guardrails + async latchReaper + kFBMethodSwapWait 3-surface unlock
    assert "#define BUFFERS                 3" in dpu_s
    assert "#define BUFFERS_COPY            2" in dpu_s
    assert '"dadascan_zc_slots"' in dpu_s
    assert "hakios_splash_nc_lo = (uint64_t)(sc.zc_slots >= 3u ? sc.buffer_pa[2] : sc.buffer_pa[0]);" in dpu_s
    assert "sc.buffer_pa[sc.shown] != sc.boot_fb_pa" in dpu_s
    assert "dada_dpu_zc_select_slot(" in dpu_s
    assert '"dadascan_zc_pipe"' in fb_s
    assert "IOMobileFramebuffer::latchReaper(" in fb_s
    assert "IOMobileFramebuffer::drainScanRetire(" in fb_s
    assert "IOMobileFramebuffer::swapWait(" in fb_s
    assert "IOMobileFramebuffer::markSwapLatched(" in fb_s
    assert "IOMobileFramebuffer::advanceSwapLatchedToCurrent(" in fb_s
    assert "fb_swap_wait_is_pending(" in fb_s
    assert "FB_SWAPWAIT_NONBLOCK" in fb_s and "FB_SWAPWAIT_SYNC_MAX_MS" in fb_s
    assert "sysctl_nx789j_fb_swapwait" in fb_s and "nx789j_fb_swapwait" in fb_s
    assert 'thread_set_thread_name(thread, "frames to the panel: latch reaper")' in fb_s

    # P1-1: companion active-touch (1.2s) & gesture-active (500ms) histograms + unlock guard + sw_busy/sw_sync
    assert "MiniIOMobileFramebuffer: from one frame to the next:" in fb_s
    assert "MiniIOMobileFramebuffer: active-touch frame intervals:" in fb_s
    assert "MiniIOMobileFramebuffer: gesture-active frame intervals:" in fb_s
    assert "sw_busy %u sw_sync %u" in fb_s
    assert "HOME_ENSURE_BATCH" in sim_s and "--no-unlock-guard" in sim_s
    assert "RE_FB_ACTIVE_HIST" in sim_s and "RE_FB_GESTURE_HIST" in sim_s and "RE_FB_ZC" in sim_s

    print(f"  [1/4] Static LF=clean, branding & Wave-7/8 (v20+v21) source invariants PASS ({len(files)} files)")


def test_wave7_c_asan() -> None:
    cpu_pure = between(
        CPU_C.read_text(encoding="utf-8"),
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    wlan_pure = between(
        WLAN_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-4 active-touch Wi-Fi scan coalescing helper",
        "/* ---- End pure Wave-4 active-touch Wi-Fi scan coalescing helper",
    )
    dpu_pure = between(
        DPU_C.read_text(encoding="utf-8"),
        "/* ---- Pure 3-slot zero-copy slot selector",
        "/* ---- End pure 3-slot zero-copy slot selector",
    )
    fb_pure = between(
        FB_CPP.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-7/8 ZC pipelined latch, SwapWait & touch-window helpers",
        "/* ---- End pure Wave-7/8 ZC pipelined latch, SwapWait & touch-window helpers",
    )
    chrono_pure = between(
        CHRONO_C.read_text(encoding="utf-8"),
        "#define RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID",
        "#ifndef CHRONO26_HOST_TEST",
    )

    harness = f'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <pthread.h>
#endif

#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#define BUFFERS      3
#define BUFFERS_COPY 2

{cpu_pure}
{wlan_pure}
{dpu_pure}
{fb_pure}
{chrono_pure}

static void test_p0_1_cpu_default_profile(void) {{
    /* Default boot without boot-arg MUST select profile=1 (3.07G/3.53G, 90/83/98 C) */
    assert(dada_cpu_default_boot_profile(false, 0u) == 1);
    assert(dada_cpu_default_boot_profile(false, 99u) == 1);
    /* Explicit boot-arg dadacpu_profile=0|1|2 respected and clamped safely */
    assert(dada_cpu_default_boot_profile(true, 0u) == 0);
    assert(dada_cpu_default_boot_profile(true, 1u) == 1);
    assert(dada_cpu_default_boot_profile(true, 2u) == 2);
    assert(dada_cpu_default_boot_profile(true, 7u) == 2);

    struct dada_cpu_profile_cfg c1;
    dada_cpu_profile_params(1, 2400000u, 0u, 0u, 750, 700, 850, true, &c1);
    assert(c1.perf_max_khz == 3072000u);
    assert(c1.prime_max_khz == 3532800u);
    assert(c1.cpu_hot_dc == 900 && c1.cpu_cool_dc == 830 && c1.cpu_too_hot_dc == 980);
}}

static void test_p0_2_wifi_180s_touch_coalesce(void) {{
    assert(wlan_bright_touch_scan_coalesce_ms(true, 4500u) == 180000u);
    assert(wlan_bright_touch_scan_coalesce_ms(false, 4500u) == 4500u);
    assert(wlan_bright_touch_scan_coalesce_ms(true, 45000u) == 180000u);
    assert(wlan_bright_touch_scan_coalesce_ms(true, 180000u) == 180000u);
    assert(wlan_bright_touch_scan_coalesce_ms(true, 200000u) == 200000u);
}}

static void test_p0_3b_home_widget_filter(void) {{
    /* Exact offline HomeKit targets blocked by default (v20 + w77 cold-boot timeout fix) */
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Home.HomeWidget", false) == true);
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Home.HomeWidget.Interactive", false) == true);
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Home.HomeEnergyWidgets", false) == true);
    /* Opt-out env restores offline HomeKit widgets */
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Home.HomeWidget", true) == false);
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Home.HomeWidget.Interactive", true) == false);
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Home.HomeEnergyWidgets", true) == false);
    /* Home.app and all healthy system widgets MUST pass untouched */
    const char *allowed[] = {{
        "com.apple.Home",
        "com.apple.Home.HomeWidgetExtra",
        "com.apple.weather.widget",
        "com.apple.mobilecal.CalendarWidgetExtension",
        "com.apple.ClockAngel",
        "com.apple.mobileslideshow.PhotosReliveWidget",
        "com.apple.Maps.GeneralMapsWidget",
        "com.apple.sleep.SleepWidgetExtension",
        "",
        NULL,
    }};
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {{
        assert(rw_chrono_should_block_widget_bundle_id(allowed[i], false) == false);
        assert(rw_chrono_should_block_widget_bundle_id(allowed[i], true) == false);
    }}
}}

static void test_p0_4_dpu_3slot_guardrails(void) {{
    /* Guardrail #1: fixed order 0 -> 1 -> 2, and slot 2 strictly forbidden while on_panel/boot_fb busy */
    assert(dada_dpu_zc_select_slot(0x0u, 3u, true) == 0);
    assert(dada_dpu_zc_select_slot(0x1u, 3u, true) == 1);
    assert(dada_dpu_zc_select_slot(0x3u, 3u, true) == -1); /* FORBIDDEN while DPU still on boot_fb! */
    /* Once DPU has latched off boot_fb (on_panel=false && boot_fb_free=true), slot 2 is unlocked */
    assert(dada_dpu_zc_select_slot(0x3u, 3u, false) == 2);
    assert(dada_dpu_zc_select_slot(0x7u, 3u, false) == -1);
    /* Releasing slot 0 always prefers slot 0 before slot 2 */
    assert(dada_dpu_zc_select_slot(0x6u, 3u, false) == 0);
    assert(dada_dpu_zc_select_slot(0x5u, 3u, false) == 1);
    /* A/B toggle zc_slots=2 strictly caps to 2 slots even when boot_fb is free */
    assert(dada_dpu_zc_select_slot(0x3u, 2u, false) == -1);
    /* Clamp out-of-range zc_slots safely to BUFFERS=3 */
    assert(dada_dpu_zc_select_slot(0x3u, 99u, false) == 2);
    assert(dada_dpu_zc_select_slot(0x7u, 99u, false) == -1);
}}

static void test_p0_4_and_p1_1_fb_pipe_and_active_touch(void) {{
    /* Active-touch 1.2s window boundary checks (FP_ARITH=0, wrap-safe) */
    uint64_t win = 1200000000ULL;
    assert(fb_frame_is_active_touch(5000000000ULL, 0ULL, win) == false);
    assert(fb_frame_is_active_touch(4999999999ULL, 5000000000ULL, win) == false);
    assert(fb_frame_is_active_touch(5000000000ULL, 5000000000ULL, win) == true);
    assert(fb_frame_is_active_touch(6200000000ULL, 5000000000ULL, win) == true);
    assert(fb_frame_is_active_touch(6200000001ULL, 5000000000ULL, win) == false);

    /* Pipe decision matrix (auto=2 ties async latchReaper cleanly to 3-slot mode for single-arg v20-zc2 A/B) */
    struct fb_zc_pipe_plan p;
    p = fb_zc_pipe_decide(2u, 3u, true, false); /* v20-all Frame 0: wakes reaper to clear boot_fb_free */
    assert(p.use_pipe && p.drain_prior && p.wake_reaper && !p.sync_wait_prev);
    p = fb_zc_pipe_decide(2u, 3u, true, true);  /* v20-all Frame N: 3-slot async pipelined */
    assert(p.use_pipe && p.drain_prior && p.wake_reaper && !p.sync_wait_prev);
    p = fb_zc_pipe_decide(2u, 2u, true, true);  /* v20-zc2 (dadascan_zc_slots=2): exact 2-slot sync control */
    assert(!p.use_pipe && !p.drain_prior && !p.wake_reaper && p.sync_wait_prev);
    p = fb_zc_pipe_decide(0u, 3u, true, true);  /* Explicit dadascan_zc_pipe=0 fallback */
    assert(!p.use_pipe && !p.drain_prior && !p.wake_reaper && p.sync_wait_prev);
    p = fb_zc_pipe_decide(1u, 2u, true, true);  /* Explicit dadascan_zc_pipe=1 override */
    assert(p.use_pipe && p.drain_prior && p.wake_reaper && !p.sync_wait_prev);
    p = fb_zc_pipe_decide(2u, 3u, false, true); /* Safe fallback if reaper thread unavailable */
    assert(!p.use_pipe && !p.drain_prior && !p.wake_reaper && p.sync_wait_prev);

    /* 2,000-frame 3-slot pipelined ZC + latchReaper surface refcount & anti-tear simulation */
    int ref_cnt[3] = {{ 1, 1, 1 }};      /* backboardd owns 3 swapchain surfaces in slots 0..2 */
    int kernel_use[3] = {{ 0, 0, 0 }};
    int live_slot = -1;
    int retiring_slot = -1;
    int dpu_scanning_slot = -1;          /* -1 = boot_fb */
    bool boot_fb_free = false;
    bool pending_latch = false;
    uint32_t claimed = 0x3u;             /* slots 0 & 1 claimed at boot; slot 2 waits for boot_fb_free */

    for (int frame = 0; frame < 2000; frame++) {{
        /* Pick a free surface (kernel_use == 0) that backboardd can draw into */
        if (boot_fb_free && (claimed & 0x4u) == 0u) {{
            int s2 = dada_dpu_zc_select_slot(claimed, 3u, false);
            assert(s2 == 2);
            claimed |= (1u << 2);
        }}
        int draw_slot = -1;
        for (int k = 0; k < 3; k++) {{
            int cand = (frame + k) % 3;
            if ((claimed & (1u << cand)) && kernel_use[cand] == 0) {{
                draw_slot = cand;
                break;
            }}
        }}
        assert(draw_slot >= 0);
        /* Anti-tear invariant: backboardd NEVER draws into the slot DPU is currently scanning out! */
        assert(draw_slot != dpu_scanning_slot);

        /* Step 1: drainScanRetire() before kicking next flip */
        if (pending_latch) {{
            dpu_scanning_slot = live_slot;
            boot_fb_free = true;
            pending_latch = false;
            if (retiring_slot >= 0) {{
                assert(kernel_use[retiring_slot] == 1);
                assert(ref_cnt[retiring_slot] == 2);
                kernel_use[retiring_slot]--;
                ref_cnt[retiring_slot]--;
                retiring_slot = -1;
            }}
        }}

        /* Step 2: present_slot(draw_slot) kicks DPU asynchronously */
        pending_latch = true;
        int prev = live_slot;
        ref_cnt[draw_slot]++;
        kernel_use[draw_slot]++;
        live_slot = draw_slot;
        retiring_slot = prev;

        /* Simulate TE latch completing asynchronously half the time BEFORE next frame arrives */
        if ((frame & 1) == 0 && pending_latch) {{
            dpu_scanning_slot = live_slot;
            boot_fb_free = true;
            pending_latch = false;
            if (retiring_slot >= 0) {{
                kernel_use[retiring_slot]--;
                ref_cnt[retiring_slot]--;
                retiring_slot = -1;
            }}
        }}
    }}

    /* Simulate releaseScanLiveSurface() drain + cleanup */
    if (pending_latch) {{
        pending_latch = false;
        if (retiring_slot >= 0) {{
            kernel_use[retiring_slot]--;
            ref_cnt[retiring_slot]--;
            retiring_slot = -1;
        }}
    }}
    if (live_slot >= 0) {{
        kernel_use[live_slot]--;
        ref_cnt[live_slot]--;
        live_slot = -1;
    }}
    assert(boot_fb_free == true);
    assert(claimed == 0x7u);
    for (int i = 0; i < 3; i++) {{
        assert(kernel_use[i] == 0);
        assert(ref_cnt[i] == 1); /* Zero leaks, zero UAF, zero double-drops! */
    }}
}}

/* Faithful model of 23G90 QuartzCore IOMFBDisplay::can_update_ + allocate_buffer (0x183f74958 / 0x183efc240) */
static int run_quartzcore_3page_sim(int32_t swapwait_enabled, uint32_t zc_slots, int frames, int *slot2_uses_out) {{
    /* 3 Pages initialized by AppleDisplay::AppleDisplay (0x18407468c: _page_count=3, _current_page=1) */
    uint32_t page_swap_id[3] = {{ 0, 0, 0 }};
    int page_buf[3] = {{ -1, -1, -1 }};
    int buf_use[4] = {{ 0, 0, 0, 0 }};
    int num_bufs = 0;
    int cur_page = 1;
    int swapped_page = 0;

    uint32_t presented = 0;
    uint32_t prev_presented = 0;
    uint32_t latched = 0;
    uint32_t next_swap_id = 0xffffff00u; /* Cross 32-bit wrap boundary mid-run! */
    int slot2_uses = 0;

    for (int f = 0; f < frames; f++) {{
        /* Periodic SwapCancel / dark-screen flush tests mid-stream */
        bool panel_off = (f == 400 || f == 900);
        if (panel_off) {{
            fb_swap_id_advance_atomic(&latched, presented);
        }}

        /* Simulate TE latch completing for the frame BEFORE the latest one (normal 120 Hz async overlap) */
        if (prev_presented != 0u) {{
            fb_swap_id_advance_atomic(&latched, prev_presented);
        }}

        /* can_update_ loop: checks min(page_count=3, 2) = 2 pages starting from cur_page, skipping swapped_page */
        int p = cur_page;
        int pages_avail = 0;
        for (int iter = 0; iter < 2; iter++) {{
            if (p == 3) p = 0;
            if (p == swapped_page) {{
                p++;
                continue;
            }}
            if (page_swap_id[p] != 0u) {{
                int next_p = (p + 1) % 3;
                uint32_t check_id = fb_swap_id_gt(page_swap_id[next_p], page_swap_id[p])
                    ? page_swap_id[next_p] : page_swap_id[p];
                bool busy = fb_swap_wait_is_pending(check_id, latched, presented, zc_slots,
                    swapwait_enabled, panel_off, false);
                if (busy) {{
                    /* 0x183f74b40: cbnz w25, 0x183f75320 -> keep Page[p].buffer bound, exit loop! */
                    break;
                }}
                if (page_buf[p] >= 0) {{
                    assert(buf_use[page_buf[p]] == 1);
                    buf_use[page_buf[p]]--;
                    page_buf[p] = -1;
                }}
                page_swap_id[p] = 0u;
            }}
            pages_avail++;
            p++;
        }}
        assert(pages_avail >= 1);

        /* allocate_buffer (0x183efc240): reuse first buffer with use_count==0, else create new buffer */
        int chosen = -1;
        for (int b = 0; b < num_bufs; b++) {{
            if (buf_use[b] == 0) {{
                chosen = b;
                break;
            }}
        }}
        if (chosen < 0) {{
            assert(num_bufs < 4);
            chosen = num_bufs++;
        }}
        buf_use[chosen]++;
        page_buf[cur_page] = chosen;
        if (chosen == 2) {{
            slot2_uses++;
        }}

        /* SwapBegin + SwapEnd (skip swap_id == 0 across wraparound) */
        if (++next_swap_id == 0u) next_swap_id = 1u;
        uint32_t sid = next_swap_id;
        page_swap_id[cur_page] = sid;
        prev_presented = presented;
        fb_swap_id_advance_atomic(&presented, sid);
        if (f == 0) {{
            /* First frame has prev==NULL -> latched synchronously on first show() */
            fb_swap_id_advance_atomic(&latched, sid);
        }}

        /* finish_update_ (0x183f59e3c): _swapped_page = _current_page; _current_page = (_current_page + 1) % 3 */
        swapped_page = cur_page;
        cur_page = (cur_page + 1) % 3;
    }}
    *slot2_uses_out = slot2_uses;
    return num_bufs;
}}

#ifndef _WIN32
struct swapwait_mt_ctx {{
    uint32_t presented;
    uint32_t latched;
    uint32_t ready;
    uint32_t done;
    uint64_t busy_hits;
    uint64_t ok_hits;
}};

static void *swapwait_reaper_fn(void *arg) {{
    struct swapwait_mt_ctx *c = (struct swapwait_mt_ctx *)arg;
    __atomic_fetch_add(&c->ready, 1u, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE)) {{
        uint32_t p = __atomic_load_n(&c->presented, __ATOMIC_ACQUIRE);
        if (p != 0u) {{
            uint32_t target = (p == 1u) ? 0xffffffffu : (p - 1u);
            fb_swap_id_advance_atomic(&c->latched, target);
        }}
    }}
    fb_swap_id_advance_atomic(&c->latched, __atomic_load_n(&c->presented, __ATOMIC_ACQUIRE));
    return NULL;
}}

static void *swapwait_poller_fn(void *arg) {{
    struct swapwait_mt_ctx *c = (struct swapwait_mt_ctx *)arg;
    uint64_t b = 0, ok = 0;
    __atomic_fetch_add(&c->ready, 1u, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) || (b + ok) == 0u) {{
        uint32_t p = __atomic_load_n(&c->presented, __ATOMIC_ACQUIRE);
        uint32_t l = __atomic_load_n(&c->latched, __ATOMIC_ACQUIRE);
        if (p != 0u) {{
            /* Poll latest presented swap_id, an orphan future ID, and an older ID */
            if (fb_swap_wait_is_pending(p, l, p, 3u, 1, false, false)) b++;
            else ok++;
            assert(fb_swap_wait_is_pending(p + 5u, l, p, 3u, 1, false, false) == false);
        }}
    }}
    __atomic_fetch_add(&c->busy_hits, b, __ATOMIC_RELAXED);
    __atomic_fetch_add(&c->ok_hits, ok, __ATOMIC_RELAXED);
    return NULL;
}}
#endif

static void test_v21_swapwait_wrap_orphan_and_3buf_sim(void) {{
    /* 1. 32-bit wrap-around comparisons */
    assert(fb_swap_id_gt(2u, 1u) == true);
    assert(fb_swap_id_gt(1u, 1u) == false);
    assert(fb_swap_id_gt(1u, 2u) == false);
    assert(fb_swap_id_gt(0u, 0xffffffffu) == true);
    assert(fb_swap_id_gt(1u, 0xfffffffeu) == true);
    assert(fb_swap_id_gt(0xfffffffeu, 1u) == false);

    /* 2. Pending decision guardrails (orphan ID, zc_slots=2, sysctl=0, panel_off, shutting_down, swap_id=0) */
    assert(fb_swap_wait_is_pending(10u, 9u, 10u, 3u, 1, false, false) == true);
    assert(fb_swap_wait_is_pending(9u, 9u, 10u, 3u, 1, false, false) == false);  /* already latched */
    assert(fb_swap_wait_is_pending(11u, 9u, 10u, 3u, 1, false, false) == false); /* orphan SwapBegin without SwapEnd! */
    assert(fb_swap_wait_is_pending(10u, 9u, 10u, 2u, 1, false, false) == false); /* v21-zc2 single-var control */
    assert(fb_swap_wait_is_pending(10u, 9u, 10u, 3u, 0, false, false) == false); /* hw.nx789j_fb_swapwait=0 */
    assert(fb_swap_wait_is_pending(10u, 9u, 10u, 3u, 1, true, false) == false);  /* panel off */
    assert(fb_swap_wait_is_pending(10u, 9u, 10u, 3u, 1, false, true) == false);  /* shutting down */
    assert(fb_swap_wait_is_pending(0u, 0u, 10u, 3u, 1, false, false) == false);  /* swap_id 0 */

    /* Wrap-around pending check across 0xffffffff -> 1 */
    assert(fb_swap_wait_is_pending(1u, 0xffffffffu, 1u, 3u, 1, false, false) == true);
    assert(fb_swap_wait_is_pending(2u, 0xffffffffu, 1u, 3u, 1, false, false) == false); /* orphan past wrap */
    assert(fb_swap_wait_is_pending(0xffffffffu, 1u, 2u, 3u, 1, false, false) == false); /* already latched pre-wrap */

    /* 3. Tight 500 ms gesture-active window check */
    uint64_t gwin = 500000000ULL;
    assert(fb_frame_is_active_touch(5500000000ULL, 5000000000ULL, gwin) == true);
    assert(fb_frame_is_active_touch(5500000001ULL, 5000000000ULL, gwin) == false);

    /* 4. QuartzCore 23G90 3-page simulation: prove legacy=2 buffers (slot2=0) vs v21=3 buffers (slot2 active!) */
    int s2_legacy = 0, s2_zc2 = 0, s2_v21 = 0;
    assert(run_quartzcore_3page_sim(0, 3u, 2000, &s2_legacy) == 2 && s2_legacy == 0);
    assert(run_quartzcore_3page_sim(1, 2u, 2000, &s2_zc2) == 2 && s2_zc2 == 0);
    assert(run_quartzcore_3page_sim(1, 3u, 2000, &s2_v21) == 3 && s2_v21 >= 600);

#ifndef _WIN32
    /* 5. Multi-threaded ASan+UBSan concurrency stress (presenter + latchReaper + 2 pollers, 20,000 swaps) */
    struct swapwait_mt_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_t th_reaper, th_p1, th_p2;
    assert(pthread_create(&th_reaper, NULL, swapwait_reaper_fn, &ctx) == 0);
    assert(pthread_create(&th_p1, NULL, swapwait_poller_fn, &ctx) == 0);
    assert(pthread_create(&th_p2, NULL, swapwait_poller_fn, &ctx) == 0);
    while (__atomic_load_n(&ctx.ready, __ATOMIC_ACQUIRE) < 3u) {{}}
    uint32_t seq = 0xfffff000u; /* Force wraparound during live concurrent polling */
    for (int i = 0; i < 50000; i++) {{
        if (++seq == 0u) seq = 1u;
        fb_swap_id_advance_atomic(&ctx.presented, seq);
    }}
    __atomic_store_n(&ctx.done, 1u, __ATOMIC_RELEASE);
    assert(pthread_join(th_reaper, NULL) == 0);
    assert(pthread_join(th_p1, NULL) == 0);
    assert(pthread_join(th_p2, NULL) == 0);
    assert(ctx.latched == ctx.presented);
    assert(ctx.busy_hits + ctx.ok_hits > 0u);
#endif
}}

int main(void) {{
    test_p0_1_cpu_default_profile();
    test_p0_2_wifi_180s_touch_coalesce();
    test_p0_3b_home_widget_filter();
    test_p0_4_dpu_3slot_guardrails();
    test_p0_4_and_p1_1_fb_pipe_and_active_touch();
    test_v21_swapwait_wrap_orphan_and_3buf_sim();
    puts("WAVE7_C_ASAN_UBSAN_PASS");
    return 0;
}}
'''

    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="wave7-asan-") as td:
        src = Path(td) / "wave7_test.c"
        exe = Path(td) / ("wave7_test.exe" if sys.platform == "win32" else "wave7_test")
        src.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            clang, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            *([] if sys.platform == "win32" else ["-pthread"]),
            str(src), "-o", str(exe),
        ]
        if sys.platform == "win32":
            # Windows clang may lack UBSan runtime libs; run ASan/UBSan on Linux/xiaoxin or plain -Werror locally
            try:
                subprocess.run(cmd, check=True, capture_output=True, text=True)
            except subprocess.CalledProcessError:
                cmd = [clang, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", str(src), "-o", str(exe)]
                subprocess.run(cmd, check=True)
        else:
            subprocess.run(cmd, check=True)
        out = subprocess.check_output([str(exe)], text=True, timeout=20)
        assert "WAVE7_C_ASAN_UBSAN_PASS" in out
    print("  [2/4] Wave-7/v20 C pure helpers + 2,000-frame 3-slot ZC pipeline simulation PASS")


def test_rootfs_deviceaccessd() -> None:
    sys.path.insert(0, str(REPO / "scripts/pack"))
    import sysopt_rootfs_patch as sp  # noqa: PLC0415

    stock_v53 = {
        "Version4": {
            "System": {"Override": {"Global": {"ActiveSoftMemoryLimit": 6}}},
            "App": {"Override": {"Global": {"ActiveSoftMemoryLimit": 2048, "ActiveHardMemoryLimit": 2048}}},
            "Daemon": {
                "Override": {
                    "com.apple.backboardd": {"ActiveSoftMemoryLimit": 400, "JetsamPriority": 180},
                    "com.apple.CommCenter": {"ActiveSoftMemoryLimit": 120, "JetsamPriority": 140},
                    "com.apple.runningboardd": {"ActiveSoftMemoryLimit": 64, "JetsamPriority": 180},
                    "com.apple.cameracaptured": {"ActiveSoftMemoryLimit": 300, "JetsamPriority": 140},
                    "com.apple.audiomxd": {"ActiveSoftMemoryLimit": 200, "InactiveHardMemoryLimit": 75, "JetsamPriority": 140},
                    "com.apple.SpringBoard": {"ActiveSoftMemoryLimit": 550, "InactiveSoftMemoryLimit": 550},
                    "com.apple.lsd": {"ActiveSoftMemoryLimit": 16, "InactiveHardMemoryLimit": 12},
                    "com.apple.linkd": {"ActiveSoftMemoryLimit": 14, "InactiveHardMemoryLimit": 10},
                    "com.apple.assetsd": {"ActiveSoftMemoryLimit": 400, "InactiveHardMemoryLimit": 22},
                    "com.apple.deviceaccessd": {"ActiveSoftMemoryLimit": 10, "InactiveHardMemoryLimit": 6},
                }
            },
            "XPCService": {"Override": {}},
        }
    }
    raw = plistlib.dumps(stock_v53, fmt=plistlib.FMT_BINARY)
    out, rep = sp.patch_jetsam_v53_plist(raw)
    parsed = plistlib.loads(out)["Version4"]
    da = parsed["Daemon"]["Override"]["com.apple.deviceaccessd"]
    assert da["ActiveSoftMemoryLimit"] == 32 and da["InactiveHardMemoryLimit"] == 24
    assert "com.apple.deviceaccessd" in rep["changes"]["Daemon.Override"]
    # Idempotence check
    out2, rep2 = sp.patch_jetsam_v53_plist(out)
    assert out2 == out and not rep2["changes"]["Daemon.Override"]
    print("  [3/4] sysopt_rootfs_patch.py com.apple.deviceaccessd (32/24M + idempotence) PASS")


def test_sim_daily_touch_dry_run() -> None:
    res = subprocess.run(
        [sys.executable, str(SIM_TOUCH_PY), "--dry-run"],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert "[PASS] sim_daily_touch.py --dry-run OK" in res.stdout
    print("  [4/5] sim_daily_touch.py --dry-run (unlock guard + active-touch + ZC parser) PASS")


def test_skywalk_traffic_rule_na_null_patch() -> None:
    patch_path = REPO / "patches/xnu-12377/skywalk-traffic-rule-na-null.patch"
    raw = patch_path.read_bytes()
    assert b"\r" not in raw, "CRLF found in skywalk-traffic-rule-na-null.patch"
    txt = raw.decode("utf-8")
    for target in (
        "bsd/skywalk/nexus/nexus_traffic_rule_inet.c",
        "bsd/skywalk/nexus/nexus_traffic_rule_eth.c",
        "inet_traffic_rule_notify",
        "eth_traffic_rule_notify",
    ):
        assert target in txt, f"Missing {target} in skywalk-traffic-rule-na-null.patch"
    assert txt.count("+	if (NA(ifp) == NULL || NA(ifp)->nifna_netif == NULL) {") == 2
    assert txt.count("+	if (nif->nif_nx == NULL || !NX_LLINK_PROV(nif->nif_nx)) {") == 2
    assert txt.count("+		err = ENOTSUP;") == 2
    print("  [5/5] skywalk-traffic-rule-na-null.patch (inet+eth NA(ifp)/nifna_netif/nif_nx NULL guards) PASS")


def main() -> int:
    print(f"=== Running NX789J Wave-7 / v21 Host Verification Suite (repo={REPO}) ===")
    test_static_invariants()
    test_wave7_c_asan()
    test_rootfs_deviceaccessd()
    test_sim_daily_touch_dry_run()
    test_skywalk_traffic_rule_na_null_patch()
    print("=== ALL 5/5 WAVE-7 / v21 HOST TESTS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
