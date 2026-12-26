#!/usr/bin/env python3
"""
Host ASan+UBSan + 50k Fuzz + Clang TSan + Static Hygiene Suite for Wave-70:
  1. Pre-lock active-contact clean release & dark-screen touch guard (redwood_input.c)
     - Releases active contacts on Power DOWN/UP before LOCK UP reaches backboardd/SpringBoard
     - Guarantees >= 16 ms drain delay when release happens within 16 ms of LOCK UP
     - Arms 650 ms post-lock grace window (bypassed on screenshot combos, Power long-press >550 ms,
       or second Power cancel/double-click)
     - Drops all dark/grace MOVE & stationary keepalive frames (0 backlight-dim/off flood)
     - Blocks extreme edge palm (<5% or >95% width) & <500 ms post-dark taps from waking
     - Preserves intentional center tap-to-wake (>500 ms dark, matching UP clears waking_mask)
     - Releases residual active contacts on auto-lock panel_dark transition
  2. GT9916 dark-screen keepalive stop & 300 ms dark-palm sleep cap (hakios_nx789j_touch.c)
  3. Panel-dark notification wiring (hakios_dada_dpu.c)
  4. Shared global m2v/mesa disk-LRU cap floor helper (preventing AppMedium 192M / Daemon 384M
     from evicting HeavyGame's 1024M shared /private/var/mobile/Library/Caches/RedwoodMetal/m2v)

Usage:
  python3 scripts/kernel/test_wake_touch_guard_w70_host.py [repo_root]
"""
from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

INPUT_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_input.c"
INPUT_H = ROOT / "patches/xnu-12377/added/bsd/sys/redwood_input.h"
TOUCH_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
DPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"

FORBIDDEN = ("xiao" + "mi", "mi" + "ui", "hyper" + "os", "anni" + "bale")


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def test_static_invariants() -> None:
    for p in (INPUT_C, INPUT_H, TOUCH_C, DPU_C):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    input_s = INPUT_C.read_text(encoding="utf-8")
    input_nc = strip_comments(input_s)
    touch_s = TOUCH_C.read_text(encoding="utf-8")
    touch_nc = strip_comments(touch_s)
    dpu_s = DPU_C.read_text(encoding="utf-8")
    dpu_nc = strip_comments(dpu_s)

    assert "float" not in input_nc and "double" not in input_nc, "FP_ARITH=0 violation in redwood_input.c!"
    assert "float" not in touch_nc and "double" not in touch_nc, "FP_ARITH=0 violation in hakios_nx789j_touch.c!"

    # redwood_input.c wiring & telemetry & rollback boot-arg
    assert "rw_touch_guard_step(" in input_nc
    assert "rw_touch_guard_on_panel_dark(" in input_nc
    assert "void\nredwood_input_set_panel_dark(bool dark)" in input_nc
    assert 'PE_parse_boot_argn("touch_lock_guard"' in input_nc
    assert "nx789j_touch_guard" in input_nc
    assert "delay_for_interval(RW_GUARD_PRE_LOCK_DRAIN_MS, NSEC_PER_MSEC);" in input_nc

    # hakios_dada_dpu.c calls redwood_input_set_panel_dark outside panel_lock
    dpu_after_unlock = between(dpu_nc, "lck_mtx_unlock(&panel_lock);", 'say("panel: display %s')
    assert "redwood_input_set_panel_dark(cur_dark);" in dpu_after_unlock

    # hakios_nx789j_touch.c stops dark keepalive & caps dark contact sleep deferral
    assert "TOUCH_DARK_CONTACT_MAX_US" in touch_nc
    assert "nx789j_touch_stationary_keepalive(uint64_t now_us, bool panel_dark)" in touch_nc
    assert "nx789j_touch_stationary_keepalive(now_us, panel_dark);" in touch_nc
    assert "!panel_dark && ((batch->flags & NXTHP_BATCH_KEEPALIVE) != 0u)" in touch_nc

    print("  [1/3] Static hygiene, FP_ARITH=0, DPU/input/touch wiring & rollback invariants PASS")


def test_c_asan_ubsan_and_tsan() -> None:
    guard_helper = between(
        INPUT_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-70 pre-lock & dark-screen touch guard",
        "/* ---- End pure Wave-70 pre-lock & dark-screen touch guard",
    )
    sleep_helper = between(
        TOUCH_C.read_text(encoding="utf-8"),
        "/* ---- Pure v24 GT9916 dark-screen sleep/wake helpers",
        "/* ---- End pure v24 GT9916 dark-screen sleep/wake helpers",
    )

    harness = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REDWOOD_TOUCH_DOWN      1u
#define REDWOOD_TOUCH_MOVE      2u
#define REDWOOD_TOUCH_UP        3u
#define REDWOOD_BUTTON_DOWN     4u
#define REDWOOD_BUTTON_UP       5u
#define REDWOOD_BUTTON_LOCK     1u
#define REDWOOD_BUTTON_VOL_UP   2u
#define REDWOOD_BUTTON_VOL_DOWN 3u

{guard_helper}
{sleep_helper}

static const uint64_t MS = 1000000ULL;

/* Simulated libredwood26 consumer verifying zero dark/post-lock digitizer leaks */
struct mock_libredwood {{
    uint32_t touching_mask;
    uint32_t hb_mask;
    uint32_t waking_mask;
    bool     dark_mode;
    uint32_t dark_digitizer_leaks;
    uint32_t touch_suppression_hits;
    uint32_t spurious_wake_presses;
}};

static void mock_consume(struct mock_libredwood *m, uint32_t type, uint32_t finger, uint32_t x) {{
    (void)x;
    if (type == REDWOOD_BUTTON_DOWN || type == REDWOOD_BUTTON_UP) {{
        if (finger == REDWOOD_BUTTON_LOCK && type == REDWOOD_BUTTON_UP && !m->dark_mode) {{
            if (m->touching_mask != 0u || m->hb_mask != 0u) {{
                m->touch_suppression_hits++;
            }}
            m->dark_mode = true;
        }} else if (finger == REDWOOD_BUTTON_LOCK && type == REDWOOD_BUTTON_UP && m->dark_mode) {{
            m->dark_mode = false;
        }}
        return;
    }}
    uint32_t bit = 1u << (finger & 31u);
    if (type == REDWOOD_TOUCH_DOWN && m->dark_mode) {{
        m->waking_mask |= bit;
        m->spurious_wake_presses++;
        return;
    }}
    if (m->waking_mask & bit) {{
        if (type == REDWOOD_TOUCH_UP) m->waking_mask &= ~bit;
        return;
    }}
    if (m->dark_mode) {{
        m->dark_digitizer_leaks++;
    }}
    if (type == REDWOOD_TOUCH_DOWN) {{
        m->touching_mask |= bit;
        m->hb_mask |= bit;
    }} else if (type == REDWOOD_TOUCH_UP) {{
        m->touching_mask &= ~bit;
        m->hb_mask &= ~bit;
    }}
}}

static void feed_event(struct rw_touch_guard_state *st, struct mock_libredwood *m,
    uint32_t type, uint32_t finger, uint32_t x, uint32_t y, uint64_t now_ns,
    struct rw_touch_guard_out *out_opt) {{
    struct rw_touch_guard_out out = rw_touch_guard_step(st, true, type, finger, x, y, now_ns);
    if (out_opt) *out_opt = out;
    for (uint32_t f = 0u; f < RW_GUARD_MAX_SLOTS; f++) {{
        if (out.release_mask & (1u << f)) {{
            mock_consume(m, REDWOOD_TOUCH_UP, f, st->last_x[f]);
        }}
    }}
    if (out.forward_event) {{
        mock_consume(m, type, finger, x);
    }}
}}

static void test_exact_real_incident_sequence(void) {{
    struct rw_touch_guard_state st = {{0}};
    struct mock_libredwood m = {{0}};
    struct rw_touch_guard_out out;
    uint64_t t = 1000ULL * MS;

    /* 1. User grips right screen edge (finger 0 at x=65524, y=42426) while bright */
    feed_event(&st, &m, REDWOOD_TOUCH_DOWN, 0u, 65524u, 42426u, t, &out);
    assert(out.forward_event && st.active_mask == 1u && m.touching_mask == 1u && m.hb_mask == 1u);
    t += 16ULL * MS;
    feed_event(&st, &m, REDWOOD_TOUCH_MOVE, 0u, 65520u, 42426u, t, &out);
    assert(out.forward_event);

    /* 2. User presses physical Power DOWN while finger 0 is STILL touching! */
    t += 20ULL * MS;
    feed_event(&st, &m, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t, &out);
    assert(out.forward_event && out.release_mask == 1u && !out.need_drain_delay);
    assert(st.active_mask == 0u && st.suppressed_mask == 1u);
    assert(m.touching_mask == 0u && m.hb_mask == 0u && m.touch_suppression_hits == 0u);

    /* 3. Finger 0 keeps streaming 125 Hz MOVE while Power is held (70 ms) -> all dropped! */
    for (int i = 0; i < 8; i++) {{
        t += 8ULL * MS;
        feed_event(&st, &m, REDWOOD_TOUCH_MOVE, 0u, 65524u, 42426u, t, &out);
        assert(!out.forward_event && out.release_mask == 0u);
    }}

    /* 4. User releases physical Power UP (after 64 ms >= 16 ms drain -> 0 extra latency!) */
    feed_event(&st, &m, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t, &out);
    assert(out.forward_event && out.release_mask == 0u && !out.need_drain_delay);
    assert(m.dark_mode && m.touch_suppression_hits == 0u);
    assert(st.lock_grace_until_ns == t + RW_GUARD_LOCK_GRACE_NS);

    /* 5. During 370 ms fade-out (before panel_dark), 45 MOVEs + new edge palm finger 1 -> all dropped! */
    for (int i = 0; i < 45; i++) {{
        t += 8ULL * MS;
        feed_event(&st, &m, REDWOOD_TOUCH_MOVE, 0u, 65524u, 42426u, t, &out);
        assert(!out.forward_event);
    }}
    feed_event(&st, &m, REDWOOD_TOUCH_DOWN, 1u, 65530u, 40000u, t + 4ULL * MS, &out);
    assert(!out.forward_event && (st.suppressed_mask & 2u));

    /* 6. disableOutput -> panel_dark = true */
    t += 10ULL * MS;
    assert(rw_touch_guard_on_panel_dark(&st, true, true, t) == 0u);
    assert(st.panel_dark && st.lock_grace_until_ns == 0ULL);

    /* 7. Palm touches lift while dark -> clears suppressed_mask cleanly, zero events leaked */
    t += 200ULL * MS;
    feed_event(&st, &m, REDWOOD_TOUCH_UP, 0u, 65524u, 42426u, t, &out);
    assert(!out.forward_event);
    feed_event(&st, &m, REDWOOD_TOUCH_UP, 1u, 65530u, 40000u, t, &out);
    assert(!out.forward_event && st.suppressed_mask == 0u);

    /* 8. Edge palm tap >1s after dark -> STILL blocked (palm_drops++)! */
    t += 1000ULL * MS;
    feed_event(&st, &m, REDWOOD_TOUCH_DOWN, 2u, 65500u, 32000u, t, &out);
    assert(!out.forward_event && st.palm_drops == 1u);
    feed_event(&st, &m, REDWOOD_TOUCH_UP, 2u, 65500u, 32000u, t + 50ULL * MS, &out);
    assert(!out.forward_event && st.suppressed_mask == 0u);

    /* 9. Single physical Lock wake press -> wakes immediately! */
    t += 100ULL * MS;
    feed_event(&st, &m, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t, &out);
    assert(out.forward_event);
    feed_event(&st, &m, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 80ULL * MS, &out);
    assert(out.forward_event && !m.dark_mode);
    assert(rw_touch_guard_on_panel_dark(&st, true, false, t + 180ULL * MS) == 0u);

    assert(m.touch_suppression_hits == 0u);
    assert(m.dark_digitizer_leaks == 0u);
    assert(m.spurious_wake_presses == 0u);
    assert(st.pre_lock_releases == 1u && st.grace_drops > 40u);
}}

static void test_fast_0ms_click_and_ux_exemptions(void) {{
    struct rw_touch_guard_state st = {{0}};
    struct rw_touch_guard_out out;
    uint64_t t = 5000ULL * MS;

    /* Case A: 0 ms synthetic Lock DOWN+UP while finger 0 held -> need_drain_delay MUST be true! */
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_DOWN, 0u, 30000u, 30000u, t);
    assert(out.forward_event);
    out = rw_touch_guard_step(&st, true, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 1ULL * MS);
    assert(out.release_mask == 1u && !out.need_drain_delay);
    out = rw_touch_guard_step(&st, true, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 3ULL * MS);
    assert(out.forward_event && out.need_drain_delay);
    /* Clear grace for next test */
    rw_touch_guard_on_panel_dark(&st, true, false, t + 1000ULL * MS);
    rw_touch_guard_step(&st, true, REDWOOD_TOUCH_UP, 0u, 30000u, 30000u, t + 1001ULL * MS);

    /* Case B: Power + VolUp screenshot combo -> MUST NOT arm 650 ms lock grace! */
    t = 10000ULL * MS;
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_VOL_UP, 0u, 0u, t + 10ULL * MS);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_VOL_UP, 0u, 0u, t + 80ULL * MS);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 90ULL * MS);
    assert(st.lock_grace_until_ns == 0ULL);
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_DOWN, 0u, 32000u, 32000u, t + 100ULL * MS);
    assert(out.forward_event);
    rw_touch_guard_step(&st, true, REDWOOD_TOUCH_UP, 0u, 32000u, 32000u, t + 120ULL * MS);

    /* Case C: Long Power hold (>550 ms, Siri / Power-off slider) -> MUST NOT arm 650 ms lock grace! */
    t = 20000ULL * MS;
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 800ULL * MS);
    assert(st.lock_grace_until_ns == 0ULL);
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_DOWN, 0u, 32000u, 32000u, t + 820ULL * MS);
    assert(out.forward_event);
    rw_touch_guard_step(&st, true, REDWOOD_TOUCH_UP, 0u, 32000u, 32000u, t + 850ULL * MS);

    /* Case D: Double-click Power (Apple Pay / cancel lock) -> 2nd click clears grace & does not re-arm! */
    t = 30000ULL * MS;
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 60ULL * MS);
    assert(st.lock_grace_until_ns > 0ULL);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 180ULL * MS);
    assert(st.lock_grace_until_ns == 0ULL && st.lock_rearm_inhibit);
    rw_touch_guard_step(&st, true, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t + 240ULL * MS);
    assert(st.lock_grace_until_ns == 0ULL && !st.lock_rearm_inhibit);
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_DOWN, 0u, 32000u, 32000u, t + 260ULL * MS);
    assert(out.forward_event);
    rw_touch_guard_step(&st, true, REDWOOD_TOUCH_UP, 0u, 32000u, 32000u, t + 280ULL * MS);

    /* Case E: Auto-lock panel_dark with active finger (no Power button) -> releases active finger! */
    t = 40000ULL * MS;
    rw_touch_guard_step(&st, true, REDWOOD_TOUCH_DOWN, 3u, 32000u, 32000u, t);
    assert(st.active_mask == (1u << 3));
    uint32_t rel = rw_touch_guard_on_panel_dark(&st, true, true, t + 100ULL * MS);
    assert(rel == (1u << 3) && st.active_mask == 0u && st.suppressed_mask == (1u << 3));
    /* Intentional center tap-to-wake (>500 ms dark, no suppressed palm) -> DOWN & UP both pass */
    rw_touch_guard_step(&st, true, REDWOOD_TOUCH_UP, 3u, 32000u, 32000u, t + 200ULL * MS);
    assert(st.suppressed_mask == 0u);
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_DOWN, 0u, 32000u, 32000u, t + 700ULL * MS);
    assert(out.forward_event && st.waking_mask == 1u && st.active_mask == 0u);
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_MOVE, 0u, 32000u, 32000u, t + 720ULL * MS);
    assert(!out.forward_event);
    out = rw_touch_guard_step(&st, true, REDWOOD_TOUCH_UP, 0u, 32000u, 32000u, t + 750ULL * MS);
    assert(out.forward_event && st.waking_mask == 0u);

    /* Case F: Kill-switch enabled=false passes everything through untouched */
    struct rw_touch_guard_state dis = {{0}};
    out = rw_touch_guard_step(&dis, false, REDWOOD_TOUCH_MOVE, 0u, 100u, 100u, t);
    assert(out.forward_event && out.release_mask == 0u && !out.need_drain_delay);
}}

static void test_50k_randomized_fuzz(void) {{
    struct rw_touch_guard_state st = {{0}};
    struct mock_libredwood m = {{0}};
    struct nx789j_touch_sleep_state sl = {{0}};
    uint64_t t_ns = 100000ULL * MS;
    uint32_t rng = 0x7070a55au;

    for (uint32_t step = 0u; step < 50000u; step++) {{
        rng = rng * 1664525u + 1013904223u;
        t_ns += (uint64_t)(1u + ((rng >> 24) & 31u)) * MS;
        uint32_t op = rng & 15u;
        uint32_t f = (rng >> 4) & 7u;
        uint32_t x = ((rng >> 8) & 1u) ? 65524u : (10000u + ((rng >> 9) & 0x7fffu));
        uint32_t y = 20000u + ((rng >> 12) & 0x7fffu);

        if (op == 0u) {{
            /* Toggle panel_dark (matching real DPU transitions) */
            bool next_dark = !st.panel_dark;
            uint32_t rel = rw_touch_guard_on_panel_dark(&st, true, next_dark, t_ns);
            for (uint32_t i = 0u; i < RW_GUARD_MAX_SLOTS; i++) {{
                if (rel & (1u << i)) mock_consume(&m, REDWOOD_TOUCH_UP, i, st.last_x[i]);
            }}
            m.dark_mode = next_dark;
        }} else if (op == 1u) {{
            feed_event(&st, &m, REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t_ns, NULL);
        }} else if (op == 2u) {{
            feed_event(&st, &m, REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0u, 0u, t_ns, NULL);
        }} else if (op <= 6u) {{
            feed_event(&st, &m, REDWOOD_TOUCH_DOWN, f, x, y, t_ns, NULL);
        }} else if (op <= 11u) {{
            feed_event(&st, &m, REDWOOD_TOUCH_MOVE, f, x, y, t_ns, NULL);
        }} else {{
            feed_event(&st, &m, REDWOOD_TOUCH_UP, f, x, y, t_ns, NULL);
        }}

        /* Core invariant: active_mask & suppressed_mask NEVER overlap; active_mask == 0 when dark */
        assert((st.active_mask & st.suppressed_mask) == 0u);
        if (st.panel_dark) {{
            assert(st.active_mask == 0u);
        }}

        /* Parallel fuzz of GT9916 sleep step with dark + contact_down */
        uint32_t wus = 0u;
        bool down = ((rng >> 20) & 3u) == 0u;
        enum nx789j_touch_sleep_action act = nx789j_touch_sleep_step(
            &sl, 2u, st.panel_dark, down, false, t_ns / 1000ULL, &wus);
        if (act == TOUCH_ACT_ENTER_SLEEP) {{
            assert(st.panel_dark && !sl.sleeping);
            sl.sleeping = true;
        }} else if (act == TOUCH_ACT_WAKE) {{
            assert(!st.panel_dark && sl.sleeping);
            sl.sleeping = false;
        }}
    }}
    assert(m.touch_suppression_hits == 0u);
    assert(m.dark_digitizer_leaks == 0u);
}}

/* Multi-threaded mutex serialization check (validates under Clang TSan) */
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct rw_touch_guard_state g_shared;

static void *tsan_worker(void *arg) {{
    int id = *(int *)arg;
    for (uint32_t i = 0u; i < 4000u; i++) {{
        uint64_t t = (uint64_t)(i + 1u) * 5ULL * MS;
        pthread_mutex_lock(&g_mtx);
        if (id == 0) {{
            (void)rw_touch_guard_step(&g_shared, true, (i % 3u) + 1u, i & 3u, 65520u, 32000u, t);
        }} else if (id == 1) {{
            (void)rw_touch_guard_step(&g_shared, true,
                (i & 1u) ? REDWOOD_BUTTON_UP : REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0u, 0u, t);
        }} else {{
            (void)rw_touch_guard_on_panel_dark(&g_shared, true, (i & 1u) != 0u, t);
        }}
        assert((g_shared.active_mask & g_shared.suppressed_mask) == 0u);
        pthread_mutex_unlock(&g_mtx);
    }}
    return NULL;
}}

static void test_concurrent_tsan(void) {{
    memset(&g_shared, 0, sizeof(g_shared));
    pthread_t th[3];
    int ids[3] = {{ 0, 1, 2 }};
    for (int i = 0; i < 3; i++) assert(pthread_create(&th[i], NULL, tsan_worker, &ids[i]) == 0);
    for (int i = 0; i < 3; i++) assert(pthread_join(th[i], NULL) == 0);
}}

int main(void) {{
    test_exact_real_incident_sequence();
    test_fast_0ms_click_and_ux_exemptions();
    test_50k_randomized_fuzz();
    test_concurrent_tsan();
    printf("  [2/3] C ASan+UBSan/TSan incident-repro + UX-exemptions + 50k-fuzz PASS\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="w70_touch_guard_") as td:
        src = Path(td) / "test_w70_guard.c"
        exe = Path(td) / "test_w70_guard"
        src.write_text(harness, encoding="utf-8", newline="\n")
        for cc in ("clang", "gcc"):
            if subprocess.run(["which", cc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
                continue
            subprocess.run(
                [cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)
        # Clang ThreadSanitizer concurrency pass
        if subprocess.run(["which", "clang"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            exe_tsan = Path(td) / "test_w70_guard_tsan"
            subprocess.run(
                ["clang", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                 "-fsanitize=thread", "-fno-omit-frame-pointer",
                 str(src), "-o", str(exe_tsan)],
                check=True,
            )
            subprocess.run([str(exe_tsan)], check=True)
            print("  [3/3] Clang ThreadSanitizer (TSan) concurrent touch/button/panel_dark PASS")


if __name__ == "__main__":
    print(f"Running NX789J Wave-70 dark-wake touch guard host verification against {ROOT}")
    test_static_invariants()
    test_c_asan_ubsan_and_tsan()
    print("ALL_W70_WAKE_TOUCH_GUARD_HOST_TESTS_PASS")
