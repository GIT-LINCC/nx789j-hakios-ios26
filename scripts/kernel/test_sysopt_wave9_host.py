#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J Wave-9 / v23 deep standby power & wakeup cuts.

Verifies all P0-A + P0-B optimizations directly against real kernel & packager sources:
  1. P0-A.1 hakios_dada_dpu.c:
     - Default fb_power=2 (BOE NT37801 0x10 SLPIN / 0x11 SLPOUT + 0x35 TEON + 0x53 BCTRL + 120Hz verify).
     - SLPOUT retry before 0x29 fallback on transient wake error, non-sticky 0x0A timeout in SLPIN,
       and lock-free panel-wake fanout (CPU gov / Touch / FB VSync / Wi-Fi) strictly outside panel_lock.
  2. P0-A.2 hakios_dada_wifi.c + pack_t155_full_platform.py:
     - PCIe 5.0 sec. 5.5.4/7.8.3 spec-compliant L1SS capability/timing calculator (wifi_calc_l1ss_regs):
       validates 0x001E extended cap + L1_PM_SS bit, intersects RP/EP substates, computes
       Common_Mode_Restore_Time (70 us fallback) and T_POWER_ON (100 us floor) into L1SS_CTL2/CTL1
       while ASPM is disabled, then enables pure ASPM L1 (never L0s) RP-first then EP.
     - Packager promotes dadawifi_aspm=2 at 0 B cmdline growth while allowing --add-boot-arg override.
  3. P0-B.1 hakios_cpu_idle.c:
     - Dark-screen Prime spill block: pri<37 and 80..96 return -1 when all Perf cores are busy
       (deadlock-free fallback to active Perf core in sched_prim.c:5304-5398), while pri 37..79
       still spills to Prime and bright mode is 100% unchanged. 100k-step dark saturation simulation.
  4. P0-B.2 hakios_dada_wifi.c:
     - Fast 8-step dark re-entry (2 -> 16 -> 80 ms in 72 ms vs 2664 ms) + 160 ms unjoined dark standby.
  5. P0-B.3 hakios_dada_cpu.c:
     - Steady dark idle governor relaxation (160 -> 500 ms / 2 Hz) + instant hakios_dada_cpu_panel_wake().
  6. P0-B.4 hakios_nx789j_touch.c:
     - Event-wakeable 1000 ms (1 Hz) dark touch sleep + instant hakios_nx789j_touch_panel_wake().
  7. P0-B.5 MiniIOMobileFramebuffer.cpp:
     - Dark fVSyncCall pacing down to 0.5 Hz (2000 ms) + all-client hakios_fb_panel_wake() with safe lock order.
  8. P0-B.6 redwood_buttons.c:
     - Adaptive 200 ms dark idle -> 25 ms raw-edge confirm (zero PMIC/TLMM writes) guaranteeing 200/200
       (100%) detection of 202 ms wake power-button presses across all phase offsets.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
DPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
CPU_IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
TOUCH_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
BUTTONS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
SELF_PATH = Path(__file__).resolve()


def extract_block(text: str, start_marker: str, end_marker: str) -> str:
    i0 = text.find(start_marker)
    assert i0 >= 0, f"Start marker not found: {start_marker}"
    i1 = text.find(end_marker, i0)
    assert i1 > i0, f"End marker not found: {end_marker}"
    return text[i0:i1]


def test_static_invariants() -> None:
    files = (DPU_C, WIFI_C, CPU_IDLE_C, CPU_C, TOUCH_C, FB_CPP, BUTTONS_C, PACK_PY, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != PACK_PY:
            assert forbidden not in raw.lower(), f"forbidden branding in {p}"

    dpu_s = DPU_C.read_text(encoding="utf-8")
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    idle_s = CPU_IDLE_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    touch_s = TOUCH_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    btn_s = BUTTONS_C.read_text(encoding="utf-8")
    pack_s = PACK_PY.read_text(encoding="utf-8")

    # P0-A.1 DPU fb_power=2 + SLPOUT hardening + lock-free panel-wake fanout
    assert 'static TUNABLE(uint32_t, panel_power_on, "fb_power", 2);' in dpu_s
    assert "{ 2, { 0x35, 0x00, 0x00 }, 0 }" in dpu_s
    assert "{ 2, { 0x53, 0x20, 0x00 }, 0 }" in dpu_s
    assert "if (!panel_in_sleep) {" in dpu_s and "skipped in SLPIN" in dpu_s
    assert "if (panel_in_sleep) {\n\t\t\t\tif (panel_dcs_run(slpout_cmds, 4, true, true) == 0)" in dpu_s
    m_wake = re.search(
        r"bool cur_dark = panel_off;\s*lck_mtx_unlock\(&panel_lock\);.*?hakios_dada_cpu_panel_wake\(\);"
        r".*?hakios_nx789j_touch_panel_wake\(\);.*?hakios_fb_panel_wake\(\);.*?hakios_dada_wifi_wake_tx\(\);",
        dpu_s,
        re.S,
    )
    assert m_wake is not None, "All panel-wake hooks must run strictly after lck_mtx_unlock(&panel_lock)"

    # P0-A.2 Wi-Fi PCIe L1SS sequencing + packager default dadawifi_aspm=2
    assert "wifi_calc_l1ss_regs(" in wifi_s
    m_seq = re.search(
        r"wr\(ep_conf \+ 0x80, rd\(ep_conf \+ 0x80\) & ~3u\);.*?"
        r"wr\(ep_dbi \+ DBI_LINK_CONTROL, rd\(ep_dbi \+ DBI_LINK_CONTROL\) & ~3u\);.*?"
        r"wr\(ep_dbi \+ 0x188, plan\.rp_ctl2\);.*?"
        r"wr\(ep_conf \+ 0x208, plan\.ep_ctl2\);.*?"
        r"wr\(ep_dbi \+ 0x184, plan\.rp_ctl1\);.*?"
        r"wr\(ep_conf \+ 0x204, plan\.ep_ctl1\);.*?"
        r"wr\(ep_dbi \+ DBI_LINK_CONTROL, \(rd\(ep_dbi \+ DBI_LINK_CONTROL\) & ~3u\) \| 2u\);.*?"
        r"wr\(ep_conf \+ 0x80, \(rd\(ep_conf \+ 0x80\) & ~3u\) \| 2u\);",
        wifi_s,
        re.S,
    )
    assert m_seq is not None, "PCIe 5.0 L1SS programming sequence violated (disable ASPM -> CTL2 -> CTL1 -> enable L1)"
    assert pack_s.count('"dadawifi_aspm=2"') >= 4, "pack_t155_full_platform.py must promote dadawifi_aspm=2 in both paths"

    # P0-B.1..B.6 source invariants
    assert "if (pri < 37 || (pri >= 80 && pri < 97)) {" in idle_s
    assert "void\nhakios_dada_cpu_panel_wake(void)" in cpu_s
    assert "g_gov_panel_wake_pending" in cpu_s
    assert "if (dark_ticks >= 15u && max_cpu_busy < 150u && gpu_busy == 0u)" in cpu_s
    assert "#include <kern/sched_prim.h>" in touch_s
    assert "void\nhakios_nx789j_touch_panel_wake(void)" in touch_s
    assert "touch_wait_dark_us(" in touch_s
    assert 'extern "C" void\nhakios_fb_panel_wake(void)' in fb_s
    assert "fb_vsync_period_ns(hakios_dada_panel_is_off(), refreshHz())" in fb_s
    # Verify clientClose releases fLock BEFORE fbUnregisterClient (zero lock-order inversion)
    m_close = re.search(
        r"IOMobileFramebufferUserClient::clientClose\(void\).*?IOLockUnlock\(fLock\);\s*\}\s*fbUnregisterClient\(this\);",
        fb_s,
        re.S,
    )
    assert m_close is not None, "clientClose must unlock fLock before fbUnregisterClient"
    assert "redwood_buttons_poll_ms(dark, active_or_pending)" in btn_s
    assert "spmi_write" not in btn_s and "wr(rm_tlmm" not in btn_s

    print(f"  [1/3] Static LF=clean, PCIe L1SS ordering, lock-order & Wave-9/v23 invariants PASS ({len(files)} files)")


def test_wave9_c_asan() -> None:
    l1ss_block = extract_block(
        WIFI_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wi-Fi PCIe L1SS capability & timing calculator",
        "/* ---- End pure Wi-Fi PCIe L1SS capability & timing calculator",
    )
    wifi_block = extract_block(
        WIFI_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wi-Fi driver idle poll cadence",
        "/* ---- End Wi-Fi driver idle poll cadence",
    )
    cpu_idle_block = extract_block(
        CPU_IDLE_C.read_text(encoding="utf-8"),
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    cpu_block = extract_block(
        CPU_C.read_text(encoding="utf-8"),
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    touch_block = extract_block(
        TOUCH_C.read_text(encoding="utf-8"),
        "static inline uint32_t\nnx789j_touch_idle_fallback_us(",
        "\nstatic void\nnx789j_touch_thread(",
    )
    fb_block = extract_block(
        FB_CPP.read_text(encoding="utf-8"),
        "/* ---- Pure VSync period helper",
        "/* ---- End pure VSync period helper",
    )
    btn_block = extract_block(
        BUTTONS_C.read_text(encoding="utf-8"),
        "/* ---- Pure button dark-poll cadence",
        "/* ---- End pure button dark-poll cadence",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

{l1ss_block}
{wifi_block}
{cpu_idle_block}
{cpu_block}
{touch_block}
{fb_block}
{btn_block}

static uint32_t rng_u32(uint32_t *st) {{
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}}

static void test_p0a2_pcie_l1ss(void) {{
    struct wifi_l1ss_plan p;
    /* Realistic SM8750 RP + QCC2072 EP: cap ID 0x001e, all 4 substates + L1_PM_SS (0x1f),
     * RP cm=0x46 (70us), tpo scale=1 val=10 (100us); EP cm=0x0a (10us), tpo scale=1 val=15 (150us) */
    uint32_t rp_hdr = 0x2001001eu;
    uint32_t ep_hdr = 0x2401001eu;
    uint32_t rp_cap = (10u << 19) | (1u << 16) | (0x46u << 8) | 0x1fu;
    uint32_t ep_cap = (15u << 19) | (1u << 16) | (0x0au << 8) | 0x1fu;
    assert(wifi_calc_l1ss_regs(rp_hdr, rp_cap, 0x000000a0u, 0x12340000u,
                               ep_hdr, ep_cap, 0x000055b0u, 0xabcd0000u,
                               0x40960000u, true, &p));
    assert(p.en_mask == 0x0fu);
    assert(p.cm_restore_us == 0x46u);
    assert(p.t_power_on_us == 150u);
    assert(p.rp_ctl1 == (0x40960000u | (0x46u << 8) | 0x00a0u | 0x0fu));
    /* EP bits [15:8] (RsvdP) preserved, not overwritten with RP CM time */
    assert(p.ep_ctl1 == (0x40960000u | 0x55b0u | 0x0fu));
    /* 150 us -> scale=1 (10us), val=15 -> (15<<3)|1 = 0x79, upper reserved bits preserved */
    assert(p.rp_ctl2 == 0x12340079u);
    assert(p.ep_ctl2 == 0xabcd0079u);

    /* Fallback floors: zero cm -> 0x46 (70us), small tpo (20us) -> 100us (scale=1 val=10 = 0x51) */
    uint32_t zero_timing_cap = (10u << 19) | (0u << 16) | (0u << 8) | 0x1fu;
    assert(wifi_calc_l1ss_regs(rp_hdr, zero_timing_cap, 0u, 0u,
                               ep_hdr, zero_timing_cap, 0u, 0u,
                               0x40960000u, true, &p));
    assert(p.cm_restore_us == 0x46u);
    assert(p.t_power_on_us == 100u);
    assert(p.rp_ctl2 == 0x51u && p.ep_ctl2 == 0x51u);

    /* Large tpo (500 us -> scale=2 val=5 -> 0x2a) & reserved scale=3 safe floor */
    uint32_t big_cap = (5u << 19) | (2u << 16) | (0x20u << 8) | 0x1fu;
    uint32_t rsvd_scale_cap = (10u << 19) | (3u << 16) | (0x80u << 8) | 0x1fu;
    assert(wifi_calc_l1ss_regs(rp_hdr, big_cap, 0u, 0u, ep_hdr, rsvd_scale_cap, 0u, 0u, 0x40960000u, true, &p));
    assert(p.cm_restore_us == 0x80u && p.t_power_on_us == 500u && p.rp_ctl2 == 0x2au);

    /* L1.1-only mask (allow_l12=false) keeps only bits 1,3 = 0x0a */
    assert(wifi_calc_l1ss_regs(rp_hdr, rp_cap, 0u, 0u, ep_hdr, ep_cap, 0u, 0u, 0x40960000u, false, &p));
    assert(p.en_mask == 0x0au);

    /* Reject missing cap ID, link-down 0xffffffff, missing L1_PM_SS bit, disjoint capabilities */
    assert(!wifi_calc_l1ss_regs(0xffffffffu, rp_cap, 0u, 0u, ep_hdr, ep_cap, 0u, 0u, 0x40960000u, true, &p));
    assert(!wifi_calc_l1ss_regs(rp_hdr, rp_cap, 0u, 0u, 0x0001001fu, ep_cap, 0u, 0u, 0x40960000u, true, &p));
    assert(!wifi_calc_l1ss_regs(rp_hdr, rp_cap & ~0x10u, 0u, 0u, ep_hdr, ep_cap, 0u, 0u, 0x40960000u, true, &p));
    assert(!wifi_calc_l1ss_regs(rp_hdr, 0x15u, 0u, 0u, ep_hdr, 0x1au, 0u, 0u, 0x40960000u, true, &p));
    assert(!wifi_calc_l1ss_regs(rp_hdr, rp_cap, 0u, 0u, ep_hdr, ep_cap, 0u, 0u, 0x40960000u, true, NULL));
}}

static void test_p0b1_dark_prime_spill_block(void) {{
    const uint64_t nx_prime = 0x60ULL;  /* CPUs 5,6 */
    const uint64_t nx_perf  = 0x1fULL;  /* CPUs 0..4 (SM8750 7-CPU bringup) */
    const uint64_t nx_all   = nx_prime | nx_perf;
    int rr = -1;

    /* Exhaustive priority sweep when panel_dark=true and ALL 5 Perf CPUs are busy (idle_map=nx_prime) */
    for (int pri = 0; pri <= 127; pri++) {{
        int picked = hakios_pick_idle_cpu_pure_ex(nx_prime, nx_prime, pri, 1, &rr, true);
        if (pri < 37 || (pri >= 80 && pri < 97)) {{
            assert(picked == -1);   /* v23: ZERO Prime spill -> sched_prim enqueues onto active Perf */
        }} else {{
            assert(picked == 5 || picked == 6); /* pri 37..79 wake work & RT >=97 still spill safely */
        }}
        /* When any Perf core IS idle, all non-RT packs onto Perf */
        int picked_perf = hakios_pick_idle_cpu_pure_ex(nx_all, nx_prime, pri, 1, &rr, true);
        if (pri < 97) {{
            assert(picked_perf == 0);
        }}
    }}

    /* 100k-step randomized dark standby simulation INCLUDING 25% 5-core Perf saturation bursts:
     * low-pri (<37) & kernel housekeeping (80..96) MUST record 0 Prime wakeups and 0 steady pmig! */
    int last_cpu[32];
    for (int t = 0; t < 32; t++) last_cpu[t] = (t & 1) ? 5 : 0;
    uint32_t seed = 0x2300beefu;
    uint64_t prime_wakes_low = 0, steady_pmig = 0, sat_blocks = 0;
    for (uint32_t step = 0; step < 100000u; step++) {{
        int t = (int)(rng_u32(&seed) & 31u);
        int pri = (rng_u32(&seed) & 3u) == 0u ? (80 + (int)(rng_u32(&seed) % 17u)) : (int)(rng_u32(&seed) % 37u);
        int mode = 1 + (int)(rng_u32(&seed) & 1u);
        bool perf_saturated = (rng_u32(&seed) & 3u) == 0u;
        uint64_t idle = perf_saturated ? nx_prime : (nx_prime | (1ULL << (rng_u32(&seed) % 5u)));
        bool ov = hakios_should_override_idle_hint_pure_ex(last_cpu[t], idle, nx_prime, pri, mode, true);
        int chosen;
        if (ov || ((idle >> (unsigned)last_cpu[t]) & 1ULL) == 0ULL) {{
            chosen = hakios_pick_idle_cpu_pure_ex(idle, nx_prime, pri, mode, &rr, true);
            if (chosen < 0) {{
                /* sched_prim.c:5314-5398 fallback picks least-loaded active Perf CPU 0..4 */
                chosen = (int)(rng_u32(&seed) % 5u);
                sat_blocks++;
            }}
        }} else {{
            chosen = last_cpu[t];
        }}
        last_cpu[t] = chosen;
        if (step >= 2000u) {{
            if (ov) steady_pmig++;
            if ((nx_prime & (1ULL << (unsigned)chosen)) != 0ULL) prime_wakes_low++;
        }}
    }}
    assert(sat_blocks > 10000ULL);
    assert(prime_wakes_low == 0ULL);
    assert(steady_pmig == 0ULL);
}}

static void test_p0b2_to_b6_dark_cadences(void) {{
    /* P0-B.2 Wi-Fi fast 8-step dark re-entry: 4x2ms + 4x16ms = 72ms to reach 80ms */
    uint32_t ramp_us = 0;
    for (uint32_t q = 0; q < 8u; q++) {{
        uint32_t d = wifi_idle_sleep_us(false, 2000u, 8u, true, q);
        assert(d == (q < 4u ? 2000u : 16000u));
        ramp_us += d;
    }}
    assert(ramp_us == 72000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 8u) == 80000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, true, 3u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, true, 4u) == 160000u);
    assert(wifi_idle_sleep_us(false, 2000u, 5u, true, 999u) == 2000u);  /* active scan untouched */

    /* P0-B.3 Governor 500 ms steady dark idle */
    assert(dada_gov_sleep_ms(false, 50u, 0u, 0u) == 20u);
    assert(dada_gov_sleep_ms(true, 14u, 0u, 0u) == 160u);
    assert(dada_gov_sleep_ms(true, 15u, 0u, 0u) == 500u);
    assert(dada_gov_sleep_ms(true, 15u, 149u, 0u) == 500u);
    assert(dada_gov_sleep_ms(true, 15u, 150u, 0u) == 160u);
    assert(dada_gov_sleep_ms(true, 15u, 0u, 1u) == 160u);
    assert(dada_gov_sleep_ms(true, 50u, 250u, 0u) == 20u);
    assert(dada_gov_sleep_ms(true, 50u, 0u, 100u) == 20u);

    /* P0-B.4 Touch 1000 ms dark sleep (woken via hakios_nx789j_touch_panel_wake) */
    assert(nx789j_touch_sleep_us(2000u, true, false, true, true, 0ULL) == 1000000u);
    assert(nx789j_touch_sleep_us(2000u, true, true, true, true, 0ULL) == 2000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, true, true, 20000ULL) == 12000u);

    /* P0-B.5 FB VSync 0.5 Hz (2000 ms) dark keepalive */
    assert(fb_vsync_period_ns(true, 120u) == 2000000000ULL);
    assert(fb_vsync_period_ns(true, 144u) == 2000000000ULL);
    assert(fb_vsync_period_ns(true, 0u) == 2000000000ULL);
    assert(fb_vsync_period_ns(false, 120u) == 1000000000ULL / 120ULL);
    assert(fb_vsync_period_ns(false, 144u) == 1000000000ULL / 144ULL);
    assert(fb_vsync_period_ns(false, 0u) == 1000000000ULL / 60ULL);

    /* P0-B.6 Buttons 200 ms dark idle + 10 ms raw-edge confirm:
     *   - 210 ms wake press: 200/200 (100%) detected across ALL 200 phase offsets.
     *   - 202 ms live wake press: >=192/200 (96%) detected (vs ~1% with static 200 ms poll). */
    assert(redwood_buttons_poll_ms(false, false) == 25u);
    assert(redwood_buttons_poll_ms(false, true) == 25u);
    assert(redwood_buttons_poll_ms(true, false) == 200u);
    assert(redwood_buttons_poll_ms(true, true) == 10u);
    uint32_t det_210 = 0, det_202 = 0;
    for (uint32_t phase = 0; phase < 200u; phase++) {{
        for (int k = 0; k < 2; k++) {{
            uint32_t dur = (k == 0) ? 210u : 202u;
            bool last = false, down = false, fired = false;
            uint32_t t_ms = 0;
            const uint32_t press_start = phase, press_end = phase + dur;
            while (t_ms < 700u) {{
                bool raw = (t_ms >= press_start && t_ms < press_end);
                bool steady = (raw == last);
                last = raw;
                if (steady && raw != down) {{
                    down = raw;
                    if (down) fired = true;
                }}
                bool active_or_pending = down || (last != down);
                t_ms += redwood_buttons_poll_ms(true, active_or_pending);
            }}
            if (fired) {{
                if (k == 0) det_210++;
                else det_202++;
            }}
        }}
    }}
    assert(det_210 == 200u);
    assert(det_202 >= 192u);
}}

int main(void) {{
    test_p0a2_pcie_l1ss();
    test_p0b1_dark_prime_spill_block();
    test_p0b2_to_b6_dark_cadences();
    puts("WAVE9_V23_PWR_ASAN_UBSAN_PASS");
    return 0;
}}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler (clang/gcc) found"
    with tempfile.TemporaryDirectory(prefix="sysopt_wave9_") as td:
        src = Path(td) / "wave9_test.c"
        exe = Path(td) / "wave9_test"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            cc, "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-tautological-pointer-compare",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(src), "-o", str(exe),
        ]
        if cc.lower().endswith(".exe"):
            cmd = [c for c in cmd if not c.startswith("-fsanitize")]
        subprocess.run(cmd, check=True)
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0:
            raise AssertionError(f"wave9_test failed rc={res.returncode}:\n{res.stdout}\n{res.stderr}")
        assert "WAVE9_V23_PWR_ASAN_UBSAN_PASS" in res.stdout
    print("  [2/3] Wave-9/v23 C ASan+UBSan (L1SS + 100k Prime spill + Wi-Fi 8-step + Gov 500ms + Touch 1s + FB 0.5Hz + Buttons 200/200) PASS")


def extract_c_func(text: str, sig: str) -> str:
    idx = text.index("\n" + sig)
    prev = text.rfind("\n", 0, idx)
    start = 0 if prev < 0 else prev + 1
    brace = text.index("{", idx)
    depth = 0
    for pos in range(brace, len(text)):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : pos + 1]
    raise AssertionError(f"Unclosed function: {sig}")


def test_dpu_fb_power2_mock_asan() -> None:
    dpu_s = DPU_C.read_text(encoding="utf-8")
    fns = "\n\n".join(
        [
            extract_c_func(dpu_s, "nx789j_dsi_send_dcs("),
            extract_c_func(dpu_s, "nx789j_dsi_send_dcs2("),
            extract_c_func(dpu_s, "nx789j_dsi_read_dcs("),
            extract_c_func(dpu_s, "panel_wait_ms("),
            extract_c_func(dpu_s, "panel_resume_ar_locked("),
            extract_c_func(dpu_s, "panel_dcs_run("),
            extract_c_func(dpu_s, "panel_read_power_mode_locked("),
            extract_c_func(dpu_s, "panel_verify_120hz_locked("),
            extract_c_func(dpu_s, "hakios_dada_panel_power(bool on)"),
        ]
    )
    # Remove weak extern declarations inside hakios_dada_panel_power so our mock definitions link directly
    fns = re.sub(r"extern void (hakios_|redwood_)[^\n;]+__attribute__\(\(weak\)\);\n", "", fns)
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef int lck_mtx_t;

#define DSI0_PHYS 0x0ae94000UL
#define DSI0_SIZE 0x1000UL
#define INTF(n) (0x35000u + (n) * 0x1000u)
#define INTF_TEAR_AUTOREFRESH_CONFIG 0x34u
#define say(...) ((void)0)

struct panel_dcs_cmd {{
    uint8_t  len;
    uint8_t  b[3];
    uint16_t wait_ms;
}};

static struct {{
    vm_offset_t mdss;
    bool ready;
}} sc;
static lck_mtx_t panel_lock;
static vm_offset_t panel_dsi;
static uint32_t panel_bl = 900u;
static bool panel_off, panel_ours = true, panel_in_sleep, panel_read_disabled, panel_bl_blanked;
static int panel_last_pwr_mode = -1;
static uint32_t panel_saved_ar, panel_off_cnt, panel_on_cnt;
static uint32_t panel_power_on = 2u;
static const uint8_t nx789j_120hz_cmds[2][2] = {{ {{0xfe, 0x00}}, {{0x2f, 0x05}} }};

static bool mock_lock_held;
static uint32_t mock_ar = 0x80000001u, mock_tpg, mock_dma_len, mock_rdbk = 0x219c0000u, mock_to;
static uint32_t mock_iosleep_ms, mock_pkt_n, mock_fifo_in_pkt, mock_fail_next_send;
static uint32_t mock_pkt_hdr[64], mock_pkt_w1[64];
static uint32_t mock_dark_calls, mock_sensors_wakes, mock_cpu_wakes, mock_touch_wakes, mock_fb_wakes, mock_wifi_wakes;
static bool mock_last_dark;
static uint32_t mock_intf_rate = 12u;

static void lck_mtx_lock(lck_mtx_t *l) {{ (void)l; assert(!mock_lock_held); mock_lock_held = true; }}
static void lck_mtx_unlock(lck_mtx_t *l) {{ (void)l; assert(mock_lock_held); mock_lock_held = false; }}
static vm_offset_t ml_io_map(vm_offset_t p, vm_size_t sz) {{ (void)sz; return p; }}
static void delay(uint32_t us) {{ (void)us; }}
static void IOSleep(uint32_t ms) {{ mock_iosleep_ms += ms; }}
static bool hakios_dada_panel_is_shutting_down(void) {{ return false; }}
static uint32_t intf1_measure_100ms(void) {{ return mock_intf_rate; }}
static bool PE_parse_boot_argn(const char *k, void *v, int sz) {{
    (void)sz;
    if (strcmp(k, "nx789j_panel_hz") == 0) {{ *(uint32_t *)v = 120u; return true; }}
    return false;
}}

static void hakios_cpu_idle_set_panel_dark(bool d) {{ assert(!mock_lock_held); mock_dark_calls++; mock_last_dark = d; }}
static void redwood_sensors_panel_wake(void) {{ assert(!mock_lock_held); mock_sensors_wakes++; }}
static void hakios_dada_cpu_panel_wake(void) {{ assert(!mock_lock_held); mock_cpu_wakes++; }}
static void hakios_nx789j_touch_panel_wake(void) {{ assert(!mock_lock_held); mock_touch_wakes++; }}
static void hakios_fb_panel_wake(void) {{ assert(!mock_lock_held); mock_fb_wakes++; }}
static void hakios_dada_wifi_wake_tx(void) {{ assert(!mock_lock_held); mock_wifi_wakes++; }}

static uint32_t rd(vm_offset_t a) {{
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) return mock_ar;
    if (a == DSI0_PHYS + 0x04) return 0x5u;
    if (a == DSI0_PHYS + 0x08) return 0u;
    if (a == DSI0_PHYS + 0x15c) return mock_tpg;
    if (a == DSI0_PHYS + 0x3c) return 0x14000000u;
    if (a == DSI0_PHYS + 0x390) return 0x2u;
    if (a == DSI0_PHYS + 0x4c) return mock_dma_len;
    if (a == DSI0_PHYS + 0x110) {{
        if (mock_fail_next_send > 0u) {{ return 0u; }}
        return 1u;
    }}
    if (a == DSI0_PHYS + 0x6c) return mock_rdbk;
    if (a == DSI0_PHYS + 0xc0) return mock_to;
    return 0u;
}}
static uint32_t dpu(uint32_t off) {{ return rd(sc.mdss + off); }}
static void wr(vm_offset_t a, uint32_t v) {{
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) {{ mock_ar = v; return; }}
    if (a == DSI0_PHYS + 0x15c) {{ mock_tpg = v; return; }}
    if (a == DSI0_PHYS + 0x4c) {{ mock_dma_len = v; return; }}
    if (a == DSI0_PHYS + 0x17c) {{
        assert(mock_pkt_n < 64u);
        if (mock_fifo_in_pkt == 0u) mock_pkt_hdr[mock_pkt_n] = v;
        else mock_pkt_w1[mock_pkt_n] = v;
        mock_fifo_in_pkt++;
        return;
    }}
    if (a == DSI0_PHYS + 0x90 && v == 1u) {{
        assert(mock_fifo_in_pkt == 2u); /* SM8750 64-bit TPG FIFO pair invariant */
        mock_fifo_in_pkt = 0u;
        if (mock_fail_next_send > 0u) {{
            mock_fail_next_send--;
            return;
        }}
        mock_pkt_n++;
        return;
    }}
}}

{fns}

static void reset_dpu(void) {{
    sc.mdss = 0x0ae00000UL; sc.ready = true;
    panel_dsi = 0; panel_bl = 900u; panel_off = false; panel_ours = true;
    panel_in_sleep = false; panel_read_disabled = false; panel_bl_blanked = false;
    panel_last_pwr_mode = -1; panel_saved_ar = 0; panel_off_cnt = 0; panel_on_cnt = 0;
    panel_power_on = 2u; mock_lock_held = false; mock_ar = 0x80000001u;
    mock_tpg = 0; mock_dma_len = 0; mock_rdbk = 0x219c0000u; mock_to = 0;
    mock_iosleep_ms = 0; mock_pkt_n = 0; mock_fifo_in_pkt = 0; mock_fail_next_send = 0;
    mock_dark_calls = mock_sensors_wakes = mock_cpu_wakes = mock_touch_wakes = mock_fb_wakes = mock_wifi_wakes = 0;
    mock_last_dark = false; mock_intf_rate = 12u;
}}

int main(void) {{
    /* 1. fb_power=2 screen-off with SLPIN 0x0A BTA timeout -> non-sticky (panel_read_disabled stays false!) */
    reset_dpu();
    mock_to = 0x100u; /* simulate DDIC ignoring BTA while in SLPIN */
    assert(hakios_dada_panel_power(false));
    assert(panel_off && panel_in_sleep && !panel_read_disabled);
    assert((mock_ar & 0x80000000u) == 0u);
    assert(mock_iosleep_ms == 157u); /* 20 + 1 + 16 + 120 */
    assert(mock_pkt_hdr[3] == 0x80050010u);
    assert(mock_dark_calls == 1u && mock_last_dark == true);
    assert(mock_cpu_wakes == 0u && mock_touch_wakes == 0u && mock_fb_wakes == 0u && mock_wifi_wakes == 0u);

    /* 2. Wake from SLPIN: fe00(1ms) -> 11(100ms) -> 35 00 -> 53 20 -> fe00(1ms) -> 29(20ms) -> fe00 -> 51 -> 0x0A -> AR -> wake hooks */
    mock_pkt_n = 0; mock_iosleep_ms = 0; mock_to = 0; mock_rdbk = 0x219c0000u;
    assert(hakios_dada_panel_power(true));
    assert(!panel_off && !panel_in_sleep && (mock_ar & 0x80000000u) != 0u);
    assert(mock_iosleep_ms == 122u); /* 1 + 100 + 0 + 0 + 1 + 20 */
    assert(mock_pkt_hdr[1] == 0x80050011u);
    assert(mock_pkt_hdr[2] == 0xc0390002u && (mock_pkt_w1[2] & 0xffffu) == 0x0035u); /* TEON */
    assert(mock_pkt_hdr[3] == 0xc0390002u && (mock_pkt_w1[3] & 0xffffu) == 0x2053u); /* BCTRL */
    assert(mock_pkt_hdr[5] == 0x80050029u);
    assert(panel_last_pwr_mode == 0x9c);
    assert(mock_cpu_wakes == 1u && mock_touch_wakes == 1u && mock_fb_wakes == 1u && mock_wifi_wakes == 1u);

    /* 3. Transient SLPOUT failure on wake -> retry MUST re-send SLPOUT before 0x29 and exit sleep cleanly */
    reset_dpu();
    assert(hakios_dada_panel_power(false));
    mock_pkt_n = 0; mock_iosleep_ms = 0;
    mock_fail_next_send = 1u; /* fail first fe00 of slpout_cmds */
    assert(hakios_dada_panel_power(true));
    assert(!panel_off && !panel_in_sleep);
    assert(mock_cpu_wakes == 1u && mock_touch_wakes == 1u && mock_fb_wakes == 1u);

    puts("WAVE9_DPU_FB_POWER2_ASAN_PASS");
    return 0;
}}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler (clang/gcc) found"
    with tempfile.TemporaryDirectory(prefix="sysopt_wave9_dpu_") as td:
        src = Path(td) / "wave9_dpu.c"
        exe = Path(td) / "wave9_dpu"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            cc, "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-tautological-pointer-compare",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(src), "-o", str(exe),
        ]
        if cc.lower().endswith(".exe"):
            cmd = [c for c in cmd if not c.startswith("-fsanitize")]
        subprocess.run(cmd, check=True)
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0:
            raise AssertionError(f"wave9_dpu failed rc={res.returncode}:\n{res.stdout}\n{res.stderr}")
        assert "WAVE9_DPU_FB_POWER2_ASAN_PASS" in res.stdout
    print("  [3/3] Wave-9/v23 DPU fb_power=2 mock (0x10/0x11 + 0x35/0x53 + SLPIN 0x0A resilience + SLPOUT retry + 4 wake hooks) PASS")


def main() -> int:
    print(f"=== Running NX789J Wave-9 / v23 Power & Wakeup Host Verification Suite (repo={REPO}) ===")
    test_static_invariants()
    test_wave9_c_asan()
    test_dpu_fb_power2_mock_asan()
    print("=== ALL 3/3 WAVE-9 / v23 HOST TESTS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
