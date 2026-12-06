#!/usr/bin/env python3
"""Host ASan+UBSan verification for NX789J v25 dark-power wave (sys-optimizer).

Covers, against the real sources:
  A. psci_smp.c  V25_PSCI_CL5_GUARD_PURE (core0_idle=2 hardening): CL5 dark-only unless psci_cl5_bright=1,
     1 s OSI -3 DENIED storm guard, guard wired before redwood_ufs_set_c0_xnu_idle(1) (loader Core 0 follows XNU),
     no printf in the idle path, kernel still never calls PSCI_SET_SUSPEND_MODE.
  B. loader.c    core0_idle_restore_pc(): OSI -> PC after the kernel came back / did not start; the only OSI
     entry stays the pre-CPU_ON core0_idle_prepare() call.
  C. redwood_ufshc.c  dark downscale hold (ufs_dark_hold_ms, opt-in; default 0 = exact v24-r3): pure helpers + an
     event-driven model of the gating thread_call proving burst coalescing, the SVS-time trade-off and no early
     downscale.
  D. redwood_adsp.c   cx.lvl/mx.lvl success-print quieting (failures always print).
All C is built with -std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined.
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
LOADER_C = REPO / "loader/loader.c"
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
ADSP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
SELF_PATH = Path(__file__).resolve()


def between(text: str, start: str, end: str) -> str:
    i0 = text.find(start)
    assert i0 >= 0, f"marker not found: {start!r}"
    i1 = text.find(end, i0 + len(start))
    assert i1 > i0, f"end marker not found: {end!r}"
    return text[i0:i1]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def test_static() -> None:
    for p in (LOADER_C, PSCI_C, UFSHC_C, ADSP_C, CPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte in {p}"
    ldr = LOADER_C.read_text(encoding="utf-8")
    psci = PSCI_C.read_text(encoding="utf-8")
    ufs = UFSHC_C.read_text(encoding="utf-8")
    adsp = ADSP_C.read_text(encoding="utf-8")
    cpu = CPU_C.read_text(encoding="utf-8")

    # A. psci_smp.c
    guard = between(psci, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")
    assert "float" not in strip_c_comments(guard) and "double" not in strip_c_comments(guard)
    assert 'PE_parse_boot_argn("psci_cl5_bright", &psci_cl5_bright' in psci
    assert "nanoseconds_to_absolutetime(NSEC_PER_SEC, &psci_cl5_win_ticks);" in psci
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci, "kernel must never switch PSCI suspend mode (v24-r2)"
    idle_fn = between(psci, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "printf(" not in idle_nc and "kprintf(" not in idle_nc, "no console output from the idle path"
    i_block = idle_nc.find("cl5_block = !psci_cl5_allowed_pure(dark, psci_cl5_bright != 0u, mach_absolute_time(),")
    i_set = idle_nc.find("redwood_ufs_set_c0_xnu_idle(1u);")
    assert 0 <= i_block < i_set, "CL5 guard must be decided before publishing cluster0_xnu_idle=1"
    assert "rem_active == 0u && !cl5_block && redwood_ufs_set_c0_xnu_idle != NULL" in idle_nc
    assert "rem_active == 0u && !cl5_block && redwood_ufs_core0_is_suspended != NULL" in idle_nc
    # v54: same choice, the C4 floor now handed in (psci_c4_floor_ns(); psci_c4_v54=0 is the Wave-5 floor)
    assert "state = psci_select_idle_state_v54_pure(psci_idle_mode, psci_osi_active, cl5_block," in idle_nc
    assert "cl5_block = os_atomic_load(&psci_cl5_disabled, relaxed) != 0u || !psci_osi_active;" in idle_nc
    assert "psci_cl5_note_denied_pure(mach_absolute_time(), &win_t0" in idle_nc
    assert "psci_smp_cl5_guard_stats" in psci and "psci_smp_cl5_guard_stats" in cpu
    assert '" cl5_storm=%llu cl5_bright=%u"' in cpu

    # B. loader.c
    assert ldr.count("psci_call(PSCI_SET_SUSPEND_MODE, 1, 0, 0)") == 1, "OSI entered only by core0_idle_prepare()"
    restore_fn = between(ldr, "static void\ncore0_idle_restore_pc(const char *why)\n{", "\n}\n")
    assert "if (loader_psci_osi_state != 1) {" in restore_fn
    assert "psci_call(PSCI_SET_SUSPEND_MODE, 0, 0, 0)" in restore_fn
    assert "loader_psci_osi_state = 0;" in restore_fn
    assert ldr.count('core0_idle_restore_pc("') == 2
    i_left = ldr.find("THE KERNEL LEFT CORE %x RUNNING")
    i_back = ldr.find('core0_idle_restore_pc("the kernel came back");')
    assert 0 < i_left < i_back, "PC restore after the cores-off check"
    i_ns = ldr.find('core0_idle_restore_pc("a kernel that did not start");')
    i_nsr = ldr.find('set_result("no-such-core"')
    assert 0 < i_ns < i_nsr
    for m in re.finditer(r'\bprint\("([^"]*core0_idle[^"]*)"', ldr):
        assert "%u" not in m.group(1), f"loader print() has no %u: {m.group(1)}"
    i_def = ldr.find("static void\ncore0_idle_restore_pc(")
    i_first_use = ldr.find('core0_idle_restore_pc("')
    assert 0 < i_def < i_first_use, "defined before use"

    # C. redwood_ufshc.c
    pure = between(ufs, "/* ---- Pure v25 UFS dark downscale hold helpers",
                   "/* ---- End pure v25 UFS dark downscale hold helpers")
    assert "#define UFS_V24_DARK_HOLD_MS_DEFAULT    0u" in pure, "hold stays opt-in (A/B via ufs_dark_hold_ms)"
    assert "ufs_v24_dark_hold_remaining_us(" in pure and "ufs_v24_clamp_hold_ms(" in pure
    assert 'PE_parse_boot_argn("ufs_dark_hold_ms", &hold_ms, sizeof(hold_ms));' in ufs
    idle_v24 = between(ufs, "void\nufshc_v24_on_idle_locked(void)\n{", "\nvoid\nufshc_v24_on_quiesce(void)")
    assert "ufs_v24_hold_pending = false;" in idle_v24
    assert "clock_interval_to_deadline((uint32_t)hold_rem, NSEC_PER_USEC, &deadline);" in idle_v24
    i_rcg = idle_v24.find("ufs_v24_rcg_write_cfg(ufs_v24_rcg_offs[i], ufs_v24_rcg_low_cfg(")
    i_hold = idle_v24.find("if (can_dn && hold_rem != 0u) {")
    assert 0 <= i_hold < i_rcg, "hold must be decided before any RCG write"
    cb = between(ufs, "static void\nufshc_power_idle_cb(", "\nstatic void\nufshc_power_resident(void)")
    assert "ufshc_v24_hold_pending != NULL && ufshc_v24_hold_pending()" in cb
    assert "!ufs_bw_on && !hc_dead && !hc_closed && !ufs_power_quiesced" in cb
    assert "dark_hold_ms=%u hold_defer=%llu" in ufs
    assert "ah8_arg = 0u" in ufs, "AH8 stays opt-in (v24-r2)"

    # D. redwood_adsp.c
    send_fn = between(adsp, "static bool\nhakios_rpmh_send_raw(", "\nbool\nhakios_rpmh_regulator(")
    assert "#define RPMH_ARC_LOG_FIRST      64u" in adsp
    assert 'bool quiet = done && mode == 0xffffffffu &&' in send_fn
    assert '(strcmp(name, "cx.lvl") == 0 || strcmp(name, "mx.lvl") == 0)' in send_fn
    assert 'done ? "done" : "NOT DONE"' in send_fn
    print("[PASS] static: CL5 dark/storm guard, OSI->PC restore, UFS dark hold, rpmh cx/mx quiet")


HARNESS_TAIL = r"""
/* ===================== A. CL5 guard ===================== */
static void test_cl5_guard(void) {
    const uint64_t W = 19200000ULL; /* 1 s at 19.2 MHz */
    /* dark-only unless psci_cl5_bright */
    assert(psci_cl5_allowed_pure(true, false, 5 * W, 0, 0, W));
    assert(!psci_cl5_allowed_pure(false, false, 5 * W, 0, 0, W));
    assert(psci_cl5_allowed_pure(false, true, 5 * W, 0, 0, W));
    /* storm window */
    uint64_t t0 = 0;
    uint32_t den = 0;
    uint64_t now = 10 * W;
    for (uint32_t i = 0; i < PSCI_CL5_DENY_STORM_LIMIT; i++) {
        assert(psci_cl5_allowed_pure(true, false, now, t0, den, W));
        den = psci_cl5_note_denied_pure(now, &t0, den, W);
        now += W / 1000ULL;
    }
    assert(den == PSCI_CL5_DENY_STORM_LIMIT && t0 == 10 * W);
    assert(!psci_cl5_allowed_pure(true, false, now, t0, den, W));
    assert(!psci_cl5_allowed_pure(true, true, t0 + W - 1, t0, den, W));
    assert(psci_cl5_allowed_pure(true, false, t0 + W, t0, den, W)); /* window over */
    den = psci_cl5_note_denied_pure(t0 + W, &t0, den, W);            /* new window restarts at 1 */
    assert(den == 1u && t0 == 11 * W);
    /* clock going backwards / unset window / zero window ticks never block forever */
    uint64_t back = 50 * W;
    assert(psci_cl5_note_denied_pure(10, &back, 999u, W) == 1u && back == 10);
    assert(psci_cl5_allowed_pure(true, false, 5, 100, 1000u, W));
    assert(psci_cl5_allowed_pure(true, false, 5 * W, 5 * W, 1000u, 0));
    uint64_t z = 0;
    assert(psci_cl5_note_denied_pure(7, &z, 0u, W) == 1u && z == 7);
    uint64_t sat = 1;
    assert(psci_cl5_note_denied_pure(2, &sat, UINT32_MAX, W) == UINT32_MAX);
}

/* Monte Carlo: the composed XNU decision never asks CL5 when bright (cl5_bright=0), when CL5 is latched
 * off, without OSI, inside a storm window, or while a sibling is active. */
static void test_cl5_compose_mc(void) {
    const uint64_t W = 24000000ULL;
    uint32_t rng = 0x2545F491u;
    uint64_t t0 = 0, now = W;
    uint32_t den = 0, cl5_req = 0, bright_cl5 = 0;
    for (int step = 0; step < 200000; step++) {
        rng = rng * 1664525u + 1013904223u;
        bool dark = (rng >> 3) & 1u;
        bool bright_ok = ((rng >> 4) & 15u) == 0u;
        bool osi = ((rng >> 8) & 7u) != 0u;
        bool latched = ((rng >> 11) & 31u) == 0u;
        bool prime = (rng >> 16) & 1u;
        uint32_t rem = ((rng >> 17) & 3u) == 0u ? 1u : 0u;
        bool c0s = (rng >> 19) & 1u;
        bool inter = ((rng >> 20) & 7u) == 0u;
        uint64_t rem_ns = (uint64_t)((rng >> 23) & 511u) * 100000ULL;
        now += (rng >> 24) * 5000ULL;
        bool cl5_block = latched || !osi;
        if (!cl5_block) {
            cl5_block = !psci_cl5_allowed_pure(dark, bright_ok, now, t0, den, W);
        }
        uint32_t st = psci_select_idle_state_pure(2u, osi, cl5_block, false, inter, dark, prime, rem, c0s, rem_ns);
        if (st == PSCI_STATE_CLUS_RET_PLL) {
            cl5_req++;
            assert(osi && !latched && !inter && rem == 0u && rem_ns >= 10000000ULL && (prime || c0s));
            assert(dark || bright_ok);
            if (!dark) bright_cl5++;
            assert(!(den >= PSCI_CL5_DENY_STORM_LIMIT && now - t0 < W));
            if (((rng >> 5) & 3u) == 0u) { /* firmware answers -3 */
                den = psci_cl5_note_denied_pure(now, &t0, den, W);
            }
        }
    }
    assert(cl5_req > 1000u && bright_cl5 > 0u);
}

/* ===================== C. UFS dark hold model ===================== */
#define US_MS 1000ULL
struct ufs_model {
    bool bw_on, scaled_down, pending, timer_armed;
    uint64_t bw_last, timer_at, hold_us;
    uint64_t dn, up, defer, svs_us, last_dn_at;
};

static void model_arm(struct ufs_model *m, uint64_t at) { m->timer_armed = true; m->timer_at = at; }

static void model_idle_locked(struct ufs_model *m, uint64_t now) {
    bool can_dn = !m->scaled_down; /* dark, post-grace, no doorbells: the rest of ufs_v24_can_downscale() */
    uint64_t rem = can_dn ? ufs_v24_dark_hold_remaining_us(now - m->bw_last, m->hold_us) : 0u;
    m->pending = false;
    if (can_dn && rem != 0u) {
        m->pending = true;
        m->defer++;
        model_arm(m, now + rem);
    } else if (can_dn) {
        /* never earlier than both the 50 ms gating delay and the hold after the last I/O */
        assert(now - m->bw_last >= 50 * US_MS);
        assert(now - m->bw_last >= m->hold_us);
        m->scaled_down = true;
        m->dn++;
        m->last_dn_at = now;
    }
}

static void model_timer(struct ufs_model *m, uint64_t now) {
    m->timer_armed = false;
    if (m->bw_on) {
        if (now - m->bw_last >= 50 * US_MS) {
            m->bw_on = false;
            model_idle_locked(m, now);
        } else {
            model_arm(m, now + 50 * US_MS);
        }
    } else if (m->pending) {
        model_idle_locked(m, now);
    }
}

static void model_run_until(struct ufs_model *m, uint64_t *clock, uint64_t t) {
    while (m->timer_armed && m->timer_at <= t) {
        uint64_t at = m->timer_at;
        if (m->scaled_down) m->svs_us += at - *clock;
        *clock = at;
        model_timer(m, at);
    }
    if (m->scaled_down) m->svs_us += t - *clock;
    *clock = t;
}

static void model_io(struct ufs_model *m, uint64_t *clock, uint64_t t, uint64_t dur) {
    model_run_until(m, clock, t);
    if (m->scaled_down) {               /* v24-r3: ALWAYS back to 403 MHz/NOM before the transfer */
        m->scaled_down = false;
        m->up++;
    }
    m->bw_on = true;
    m->bw_last = t;
    model_run_until(m, clock, t + dur);
    assert(!m->scaled_down);            /* no transfer ever runs at SVS */
    m->bw_last = t + dur;               /* ufshc_power_maybe_schedule_idle() */
    model_arm(m, t + dur + 50 * US_MS);
}

static void run_trace(uint64_t hold_ms, struct ufs_model *out, uint64_t *span) {
    struct ufs_model m;
    memset(&m, 0, sizeof(m));
    m.hold_us = (uint64_t)ufs_v24_clamp_hold_ms((uint32_t)hold_ms) * US_MS;
    uint64_t clock = 0, t = 0;
    uint32_t rng = 0xC0FFEE11u;
    for (int burst = 0; burst < 600; burst++) {
        rng = rng * 1103515245u + 12345u;
        t += 400 * US_MS + (uint64_t)((rng >> 8) % 2600u) * US_MS;     /* a burst every 0.4..3 s */
        uint32_t n = 1u + ((rng >> 20) % 8u);
        for (uint32_t k = 0; k < n; k++) {
            rng = rng * 1103515245u + 12345u;
            model_io(&m, &clock, t, 150u + ((rng >> 9) % 600u));
            t += 5 * US_MS + (uint64_t)((rng >> 16) % 275u) * US_MS;   /* 5..280 ms inside a burst */
        }
    }
    t += 20000 * US_MS;
    model_run_until(&m, &clock, t);
    assert(m.scaled_down);              /* the deferred downscale always lands once I/O stops */
    *out = m;
    *span = t;
}

static void test_ufs_hold(void) {
    assert(ufs_v24_dark_hold_remaining_us(0, 0) == 0u);
    assert(ufs_v24_dark_hold_remaining_us(123456, 0) == 0u);
    assert(ufs_v24_dark_hold_remaining_us(0, 300000) == 300000u);
    assert(ufs_v24_dark_hold_remaining_us(299999, 300000) == 1u);
    assert(ufs_v24_dark_hold_remaining_us(300000, 300000) == 0u);
    assert(ufs_v24_dark_hold_remaining_us(UINT64_MAX, 300000) == 0u);
    assert(ufs_v24_clamp_hold_ms(0) == 0u);
    assert(ufs_v24_clamp_hold_ms(300) == 300u);
    assert(ufs_v24_clamp_hold_ms(UINT32_MAX) == UFS_V24_DARK_HOLD_MS_MAX);
    assert(UFS_V24_DARK_HOLD_MS_DEFAULT == 0u);

    struct ufs_model legacy, h100, held, held1s;
    uint64_t span0, spanh, span1, span2;
    run_trace(0, &legacy, &span0);
    run_trace(100, &h100, &spanh);
    run_trace(300, &held, &span1);
    run_trace(1000, &held1s, &span2);
    assert(legacy.defer == 0u);         /* hold 0 == exact v24-r3 */
    assert(legacy.dn == legacy.up + 1u && held.dn == held.up + 1u && h100.dn == h100.up + 1u);
    printf("  ufs model: hold=0 cycles=%llu svs=%llu%% | hold=100 cycles=%llu svs=%llu%% | hold=300 cycles=%llu svs=%llu%% defer=%llu | hold=1000 cycles=%llu svs=%llu%%\n",
        (unsigned long long)legacy.dn, (unsigned long long)(legacy.svs_us * 100u / span0),
        (unsigned long long)h100.dn, (unsigned long long)(h100.svs_us * 100u / spanh),
        (unsigned long long)held.dn, (unsigned long long)(held.svs_us * 100u / span1), (unsigned long long)held.defer,
        (unsigned long long)held1s.dn, (unsigned long long)(held1s.svs_us * 100u / span2));
    /* monotone trade-off: a longer hold never adds cycles and never adds SVS time */
    assert(h100.dn <= legacy.dn && held.dn <= h100.dn && held1s.dn <= held.dn);
    assert(h100.svs_us <= legacy.svs_us + 1000u && held.svs_us <= h100.svs_us && held1s.svs_us <= held.svs_us);
    /* 300 ms coalesces every burst of this trace into a single NOM<->SVS cycle */
    assert(held.dn <= 601u);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_cl5_guard();
    test_cl5_compose_mc();
    test_ufs_hold();
    printf("v25_dark_asan: ALL PASS (CL5 guard + 200k compose MC + UFS hold model)\n");
    return 0;
}
"""


def test_c() -> None:
    psci = PSCI_C.read_text(encoding="utf-8")
    ufs = UFSHC_C.read_text(encoding="utf-8")
    h1 = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    guard = between(psci, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")
    ufs_pure = between(ufs, "/* ---- Pure v25 UFS dark downscale hold helpers",
                       "/* ---- End pure v25 UFS dark downscale hold helpers")
    head = """#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define PSCI_RET_DENIED         (-3)
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
#define HAKIOS_RPMPD_LEVEL_SVS  128u
#define HAKIOS_RPMPD_LEVEL_NOM  256u
"""
    src = head + h1 + "\n" + guard + "\n" + ufs_pure + "\n" + HARNESS_TAIL
    cc = os.environ.get("CC") or shutil.which("clang-18") or shutil.which("clang") or shutil.which("gcc")
    assert cc, "no host C compiler"
    with tempfile.TemporaryDirectory(prefix="v25_dark_") as td:
        c_path = Path(td) / "v25.c"
        b_path = Path(td) / "v25"
        c_path.write_text(src, encoding="utf-8", newline="\n")
        cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
               "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
               str(c_path), "-o", str(b_path)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print("COMPILE FAILED\n", r.stdout, r.stderr, file=sys.stderr)
            raise SystemExit(1)
        r = subprocess.run([str(b_path)], capture_output=True, text=True)
        print(r.stdout.rstrip())
        if r.returncode != 0:
            print("RUN FAILED\n", r.stderr, file=sys.stderr)
            raise SystemExit(1)
    print("[PASS] C ASan+UBSan: CL5 guard, compose Monte Carlo, UFS hold model")


if __name__ == "__main__":
    print(f"v25 dark-power host verification against {REPO}")
    test_static()
    test_c()
    print("ALL v25 DARK HOST CHECKS PASS")
