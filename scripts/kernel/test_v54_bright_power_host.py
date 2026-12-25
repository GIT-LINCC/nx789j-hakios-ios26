#!/usr/bin/env python3
"""
v54 bright-screen power: host checks (static + ASan/UBSan C harness, FP_ARITH=0).

  A. psci_smp.c  V54_PSCI_C4_PURE: C4 floors from the phone's own idle-states (medium c4 560 us /
     large c4 686 us min-residency, ~130 us exit): bright quiet 1 ms, touch/GPU boost 2 ms, dark 0.6 ms
     (Wave-5 had 2.5 ms / 12 ms: no C4 at all while anything moved at 120 Hz -> wfiskip 10.55 M / 99 min);
     psci_c4_v54=0 restores Wave-5 exactly; psci_cl5_bright=2 = Prime-cluster-only CL5 while lit, no boost.
  B. hakios_cpu_idle.c V54_PRIME_STICKY_PURE: on a lit screen without a touch in the last 1.5 s, no forced
     Perf->Prime override and Perf-first idle search for pri >= 37 (p2p = pmig = 2.78 M / 99 min ping-pong);
     dark / gaming (mode 2) / off (mode 0) / touching: bit-identical to the previous policy.
  C. MiniIOMobileFramebuffer.cpp v54 VSync idle cadence: 2 s after the last swap/touch 60 Hz, after 5 s
     fb_vsync_idle_hz (30) instead of 120 Hz VSync messages to backboardd; next swap / touch kicks it back.

Usage: python3 scripts/kernel/test_v54_bright_power_host.py [repo_root]
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
PSCI_C = ROOT / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
IDLE_C = ROOT / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
FB_CPP = ROOT / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
V25_PY = ROOT / "scripts/kernel/test_sysopt_v25_dark_host.py"
SELF = Path(__file__).resolve()


def between(src: str, a: str, b: str) -> str:
    i = src.index(a)
    j = src.index(b, i)
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def test_static() -> None:
    for p in (PSCI_C, IDLE_C, FB_CPP, V25_PY, SELF):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte in {p}"
    psci = PSCI_C.read_text(encoding="utf-8")
    idle = IDLE_C.read_text(encoding="utf-8")
    fb = FB_CPP.read_text(encoding="utf-8")

    # A. psci_smp.c
    v54 = between(psci, "/* V54_PSCI_C4_PURE_START */", "/* V54_PSCI_C4_PURE_END */")
    h1 = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    assert v54 in h1, "v54 pure helpers live inside the H1 slice (extracted by test_sysopt_v24_h1_host.py)"
    for blk in (v54,):
        nc = strip_c_comments(blk)
        assert "float" not in nc and "double" not in nc, "FP_ARITH=0"
    assert "psci_idle_min_residency_ns(interactive, dark)" in h1, "legacy wrapper keeps the Wave-5 floor"
    assert 'PE_parse_boot_argn("psci_c4_v54", &psci_c4_v54' in psci
    assert 'PE_parse_boot_argn("psci_c4_quiet_us", &psci_c4_quiet_us' in psci
    assert 'PE_parse_boot_argn("psci_c4_active_us", &psci_c4_active_us' in psci
    assert "static uint32_t psci_cl5_bright = 2u;" in psci, "v58-w8 default must promote psci_cl5_bright=2"
    assert "#define PSCI_CL5_BRIGHT_DEFAULT         2u" in v54
    assert "psci_cl5_bright = psci_cl5_bright_resolve_pure(has_cl5_bright, psci_cl5_bright);" in psci
    idle_fn = between(psci, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "uint64_t c4_min_ns = psci_c4_floor_ns(interactive, dark);" in idle_nc
    assert "state = psci_select_idle_state_v54_pure(psci_idle_mode, psci_osi_active, cl5_block," in idle_nc
    assert "interactive, is_prime, rem_active, core0_susp, rem_ns, c4_min_ns);" in idle_nc
    i_v25 = idle_nc.find("cl5_block = !psci_cl5_allowed_pure(dark, psci_cl5_bright != 0u, mach_absolute_time(),")
    i_v54 = idle_nc.find("cl5_block = psci_cl5_bright_prime_only_block_pure(psci_cl5_bright, dark, is_prime, interactive);")
    i_pub = idle_nc.find("redwood_ufs_set_c0_xnu_idle(1u);")
    assert 0 <= i_v25 < i_v54 < i_pub, "CL5 gates decided before publishing cluster0_xnu_idle=1"
    assert "printf(" not in idle_nc, "no console output from the idle path"
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci
    seti = between(psci, "void\nhakios_psci_set_interactive(bool interactive, bool dark)\n{", "\n}\n")
    assert "if (interactive && !dark && hakios_fb_touch_kick != NULL) {" in seti
    assert "extern void hakios_fb_touch_kick(void) __attribute__((weak));" in psci

    # B. hakios_cpu_idle.c
    st = between(idle, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    nc = strip_c_comments(st)
    assert "float" not in nc and "double" not in nc
    ov_fn = between(idle, "bool\nhakios_should_override_idle_hint(int hint_cpu, uint64_t idle_map, int pri)\n{", "\n}\n")
    pk_fn = between(idle, "int\nhakios_pick_idle_cpu(uint64_t idle_map, int pri, int *rr_cursor)\n{", "\n}\n")
    assert "hakios_should_override_idle_hint_v54(hint_cpu, idle_map, pmask, pri, mode, dark, touch)" in ov_fn
    assert "hakios_pick_idle_cpu_v54(idle_map, pmask, pri, mode, rr_cursor, dark, touch)" in pk_fn
    assert "bool touch = (mode == 1 && !dark) ? hakios_touch_active_now() : false;" in ov_fn
    assert "bool touch = (mode == 1 && !dark) ? hakios_touch_active_now() : false;" in pk_fn
    assert "extern uint64_t redwood_touch_last;" in idle

    # C. MiniIOMobileFramebuffer.cpp
    vs = between(fb, "/* ---- Pure v54 VSync idle-cadence helper", "/* ---- End pure v54 VSync idle-cadence helper")
    nc = strip_c_comments(vs)
    assert "float" not in nc and "double" not in nc
    assert "fb_vsync_period_ns(hakios_dada_panel_is_off(), refreshHz())" in fb, "Wave-9 call kept verbatim"
    arm = between(fb, "IOMobileFramebufferUserClient::armVSync(void)\n{", "\n}\n")
    assert "period_ns = fb_vsync_idle_period_ns(base_ns, sinceP, sinceT, gVsyncIdleHz);" in arm
    assert "if (!panelOff) {" in arm, "dark keeps its 0.5 Hz keepalive untouched"
    pres = between(fb, "IOMobileFramebuffer::present(const uint8_t * swap)\n{", "\nvoid\nIOMobileFramebuffer::presenterMain(")
    assert "__atomic_store_n(&gFBLastPresentAbs, now, __ATOMIC_RELAXED);" in pres
    i_unlock = pres.rfind("IOLockUnlock(fSwapLock);")
    i_kick = pres.find("fbVsyncKickAsync();")
    assert 0 <= i_unlock < i_kick, "the kick is issued after fSwapLock is dropped"
    kick = between(fb, 'extern "C" void\nhakios_fb_touch_kick(void)\n{', "\n}\n")
    assert "IOLock" not in kick and "lck_mtx" not in kick, "hakios_fb_touch_kick() takes no lock (any context)"
    fired = between(fb, "static void\nfbVsyncKickFired(", "\n}\n")
    assert "hakios_fb_panel_wake();" in fired
    assert "gFBKickCall, call, __ATOMIC_RELEASE" in fb
    assert 'TUNABLE(uint32_t, gVsyncIdleHz, "fb_vsync_idle_hz", 30)' in fb
    assert "nx789j_bright_power" in fb
    assert fb.count("fbVsyncKickFired(thread_call_param_t") == 1
    assert "fb_present_is_active_motion_w58(" in fb, "Wave-58 low-rate overlay VSync filter missing"
    assert "gFBLastActivePresentAbs" in fb
    print("  [1/2] static: C4 floors / CL5 prime-only / sched quiet-bright / VSync idle cadence wiring PASS")


HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
#define PSCI_RET_DENIED         (-3)

@H1@

@ORYON@
@STICKY@

@VSYNC@
@VSYNC54@

static uint32_t rng_state = 0x5eed1234u;
static uint32_t rnd(void) { rng_state = rng_state * 1664525u + 1013904223u; return rng_state >> 8; }

/* ================= A. C4 floors ================= */
static void test_c4_floors(void) {
	/* legacy profile untouched */
	assert(psci_idle_min_residency_ns(false, true) == 600000ULL);
	assert(psci_idle_min_residency_ns(true, false) == 12000000ULL);
	assert(psci_idle_min_residency_ns(false, false) == 2500000ULL);
	/* v54 defaults */
	assert(psci_idle_min_residency_v54_ns(false, true, 1000u, 2000u) == 600000ULL);
	assert(psci_idle_min_residency_v54_ns(true, true, 1000u, 2000u) == 600000ULL);
	assert(psci_idle_min_residency_v54_ns(false, false, 1000u, 2000u) == 1000000ULL);
	assert(psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u) == 2000000ULL);
	/* clamps: never below the vendor break-even, never above the Wave-5 interactive floor */
	assert(psci_idle_min_residency_v54_ns(false, false, 0u, 0u) == 600000ULL);
	assert(psci_idle_min_residency_v54_ns(true, false, 1u, 100u) == 600000ULL);
	assert(psci_idle_min_residency_v54_ns(true, false, 1u, 99999999u) == 12000000ULL);
	assert(psci_idle_min_residency_v54_ns(false, false, 2500u, 12000u) == psci_idle_min_residency_ns(false, false));
	assert(psci_idle_min_residency_v54_ns(true, false, 2500u, 12000u) == psci_idle_min_residency_ns(true, false));
	/* vendor numbers (nx789j-stock.dts): min-residency 560 / 686 us, exit 129 / 130 us */
	assert(psci_idle_min_residency_v54_ns(false, false, 1000u, 2000u) >= 686000ULL);
	assert(130ULL * 1000ULL * 1000ULL / psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u) <= 65ULL); /* <= 6.5% */

	/* the legacy 10-arg choice == v54 choice with the legacy floor, over a grid */
	const uint64_t rems[] = { 0, 599999, 600000, 999999, 1000000, 1999999, 2000000, 2499999, 2500000,
	                          8333333, 9999999, 10000000, 11999999, 12000000, 20000000 };
	for (uint32_t mode = 0; mode <= 2; mode++)
	for (int osi = 0; osi < 2; osi++) for (int cl5d = 0; cl5d < 2; cl5d++) for (int c4d = 0; c4d < 2; c4d++)
	for (int inter = 0; inter < 2; inter++) for (int dark = 0; dark < 2; dark++) for (int pr = 0; pr < 2; pr++)
	for (uint32_t ra = 0; ra < 2; ra++) for (int c0 = 0; c0 < 2; c0++)
	for (unsigned k = 0; k < sizeof(rems) / sizeof(rems[0]); k++) {
		uint32_t a = psci_select_idle_state_pure(mode, osi, cl5d, c4d, inter, dark, pr, ra, c0, rems[k]);
		uint32_t b = psci_select_idle_state_v54_pure(mode, osi, cl5d, c4d, inter, pr, ra, c0, rems[k],
		    psci_idle_min_residency_ns(inter, dark));
		assert(a == b);
	}
	/* v54: C4 inside a 120 Hz frame while touching, never CL5 while touching */
	assert(psci_select_idle_state_v54_pure(1u, false, true, false, true, false, 1u, false, 2500000ULL,
	    psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u)) == PSCI_STATE_CORE_RET);
	assert(psci_select_idle_state_pure(1u, false, true, false, true, false, false, 1u, false, 2500000ULL) == 0u);
	assert(psci_select_idle_state_v54_pure(2u, true, false, false, true, true, 0u, false, 20000000ULL,
	    2000000ULL) == PSCI_STATE_CORE_RET);
	assert(psci_select_idle_state_v54_pure(1u, false, true, true, false, false, 1u, false, 20000000ULL,
	    1000000ULL) == 0u); /* c4 latched off */

	/* CL5 psci_cl5_bright=2: Prime cluster only, never during a boost, never affects dark */
	for (uint32_t m = 0; m <= 2; m++) for (int d = 0; d < 2; d++) for (int p = 0; p < 2; p++) for (int i = 0; i < 2; i++) {
		bool blk = psci_cl5_bright_prime_only_block_pure(m, d, p, i);
		bool want = (!d && m == 2u && (!p || i));
		assert(blk == want);
	}
	/* v58-w8: default promoted to 2 (Prime-only while lit & quiet), 100% overridable via boot-arg */
	assert(psci_cl5_bright_resolve_pure(false, 0u) == 2u);
	assert(psci_cl5_bright_resolve_pure(false, 1u) == 2u);
	assert(psci_cl5_bright_resolve_pure(false, 99u) == 2u);
	assert(psci_cl5_bright_resolve_pure(true, 0u) == 0u);  /* explicit A/B rollback to dark-only */
	assert(psci_cl5_bright_resolve_pure(true, 1u) == 1u);  /* explicit both clusters lit */
	assert(psci_cl5_bright_resolve_pure(true, 2u) == 2u);  /* explicit Prime-only lit */
	assert(psci_cl5_bright_resolve_pure(true, 3u) == 1u);  /* >2 clamps to 1 */
	assert(psci_cl5_bright_resolve_pure(true, UINT32_MAX) == 1u);
}

/* 120 Hz UI timeline: per-CPU idle gaps between per-frame work; how many become C4 */
static void test_c4_timeline(void) {
	uint64_t leg_c4 = 0, leg_skip = 0, v_c4 = 0, v_skip = 0, leg_q_c4 = 0, v_q_c4 = 0, leg_q_skip = 0, v_q_skip = 0;
	for (int i = 0; i < 120 * 60 * 7; i++) {               /* 1 minute, 7 CPUs */
		uint64_t gap = 300000ULL + (uint64_t)(rnd() % 7800000u);   /* 0.3 .. 8.1 ms gaps inside 8.33 ms frames */
		/* touching (interactive) */
		uint64_t lf = psci_idle_min_residency_ns(true, false), vf = psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u);
		if (gap >= lf) leg_c4++; else if (gap >= 600000ULL) leg_skip++;
		if (gap >= vf) v_c4++; else if (gap >= 600000ULL) v_skip++;
		/* quiet lit */
		lf = psci_idle_min_residency_ns(false, false); vf = psci_idle_min_residency_v54_ns(false, false, 1000u, 2000u);
		if (gap >= lf) leg_q_c4++; else if (gap >= 600000ULL) leg_q_skip++;
		if (gap >= vf) v_q_c4++; else if (gap >= 600000ULL) v_q_skip++;
	}
	assert(leg_c4 == 0u);                          /* Wave-5: never C4 while anything moves at 120 Hz */
	assert(v_c4 > 0u && v_skip * 4u < leg_skip);    /* v54: >75% of the old wfiskips become C4 */
	assert(v_q_c4 > leg_q_c4 && v_q_skip * 3u < leg_q_skip);
	printf("    c4 timeline (1 min, 7 cpus, 120 Hz): touching legacy c4=%llu skip=%llu -> v54 c4=%llu skip=%llu; "
	    "quiet legacy c4=%llu skip=%llu -> v54 c4=%llu skip=%llu\n",
	    (unsigned long long)leg_c4, (unsigned long long)leg_skip, (unsigned long long)v_c4, (unsigned long long)v_skip,
	    (unsigned long long)leg_q_c4, (unsigned long long)leg_q_skip, (unsigned long long)v_q_c4, (unsigned long long)v_q_skip);
}

/* ================= B. scheduler ================= */
#define NX_PRIME 0x60ULL     /* cpus 5, 6 */
#define NX_ALL   0x7fULL
static void test_sched_equivalence(void) {
	for (int it = 0; it < 200000; it++) {
		uint64_t idle = (uint64_t)(rnd() & 0x7fu);
		int hint = (int)(rnd() % 7u);
		int pri = (int)(rnd() % 100u);
		int mode = (int)(rnd() % 3u);
		bool dark = (rnd() & 1u) != 0u;
		bool touch = (rnd() & 1u) != 0u;
		int rr1 = (int)(rnd() % 7u) - 1, rr2 = rr1;
		bool lo = hakios_should_override_idle_hint_pure_ex(hint, idle, NX_PRIME, pri, mode, dark);
		bool vo = hakios_should_override_idle_hint_v54(hint, idle, NX_PRIME, pri, mode, dark, touch);
		int lp = hakios_pick_idle_cpu_pure_ex(idle, NX_PRIME, pri, mode, &rr1, dark);
		int vp = hakios_pick_idle_cpu_v54(idle, NX_PRIME, pri, mode, &rr2, dark, touch);
		bool quiet = hakios_quiet_bright_pure(mode, dark, touch);
		if (!quiet) {
			assert(lo == vo && lp == vp && rr1 == rr2);     /* dark / mode 0,2 / touching: identical */
		} else {
			/* quiet lit: never a forced Perf->Prime move */
			if (((NX_PRIME >> hint) & 1ULL) == 0ULL) assert(!vo);
			else assert(vo == lo);                          /* Prime->Perf consolidation rules unchanged */
			if (hakios_prime_tier_for_pri(pri, mode) > 0 && (idle & ~NX_PRIME) != 0ULL) {
				assert(vp >= 0 && ((NX_PRIME >> vp) & 1ULL) == 0ULL);   /* Perf first */
			} else {
				assert(vp == lp);
			}
		}
		if (idle == 0ULL) assert(vp == -1);
		if (vp >= 0) assert(((idle >> vp) & 1ULL) != 0ULL);          /* only ever an idle cpu */
	}
	/* quiet lit spills to Prime when every Perf core is busy (a real load still gets the big cores) */
	int rr = -1;
	assert(hakios_pick_idle_cpu_v54(NX_PRIME, NX_PRIME, 47, 1, &rr, false, false) == 5);
	assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, false) == 0);
	assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, true) == 6);   /* touching: Prime rr */
	assert(!hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, false));
	assert(hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, true));
	assert(hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 2, false, false)); /* gaming */
	assert(hakios_should_override_idle_hint_v54(5, NX_ALL, NX_PRIME, 85, 1, false, false)); /* fb threads back to Perf */
}

/* The ping-pong seen on the phone: UI threads woken every frame, Prime sometimes busy */
static void test_sched_pingpong(void) {
	for (int variant = 0; variant < 3; variant++) {      /* 0 legacy, 1 v54 quiet, 2 v54 touching */
		int last[6] = { 0, 1, 2, 3, 0, 1 };
		uint64_t to_prime_moves = 0, wakes = 0;
		int rr = -1;
		rng_state = 0xabcdef01u;
		for (int f = 0; f < 120 * 60; f++) {           /* 1 minute of 120 Hz frames */
			for (int t = 0; t < 6; t++) {
				uint64_t busy = 0;
				if ((rnd() % 100u) < 35u) busy |= 1ULL << 5;   /* other work on the Prime cores */
				if ((rnd() % 100u) < 35u) busy |= 1ULL << 6;
				if ((rnd() % 100u) < 30u) busy |= 1ULL << (rnd() % 5u);
				uint64_t idle = NX_ALL & ~busy;
				int pri = 47, chosen;
				bool hint_idle = ((idle >> last[t]) & 1ULL) != 0ULL;
				bool ov;
				if (variant == 0) ov = hakios_should_override_idle_hint_pure_ex(last[t], idle, NX_PRIME, pri, 1, false);
				else ov = hakios_should_override_idle_hint_v54(last[t], idle, NX_PRIME, pri, 1, false, variant == 2);
				if (hint_idle && !ov) chosen = last[t];
				else if (variant == 0) chosen = hakios_pick_idle_cpu_pure_ex(idle, NX_PRIME, pri, 1, &rr, false);
				else chosen = hakios_pick_idle_cpu_v54(idle, NX_PRIME, pri, 1, &rr, false, variant == 2);
				if (chosen < 0) chosen = last[t];
				if (((NX_PRIME >> last[t]) & 1ULL) == 0ULL && ((NX_PRIME >> chosen) & 1ULL) != 0ULL) to_prime_moves++;
				last[t] = chosen;
				wakes++;
			}
		}
		printf("    ping-pong sim variant %d (0=legacy 1=v54 quiet 2=v54 touching): %llu Perf->Prime moves in %llu wakes (%llu/s)\n",
		    variant, (unsigned long long)to_prime_moves, (unsigned long long)wakes,
		    (unsigned long long)(to_prime_moves / 60u));
		fflush(stdout);
		static uint64_t legacy;
		if (variant == 0) { legacy = to_prime_moves; assert(legacy > 1000u); }
		if (variant == 1) assert(to_prime_moves * 20u < legacy);          /* >95% fewer cross-cluster moves */
		if (variant == 2) assert(to_prime_moves == legacy);               /* touching: identical */
	}
	assert(hakios_touch_active_pure(1000, 0, 100) == false);
	assert(hakios_touch_active_pure(1000, 950, 100) == true);
	assert(hakios_touch_active_pure(1000, 900, 100) == false);
	assert(hakios_touch_active_pure(900, 1000, 100) == false);           /* stale / wrapped */
	assert(hakios_touch_active_pure(1000, 950, 0) == false);
}

/* ================= C. VSync idle cadence ================= */
static void test_vsync(void) {
	const uint64_t S = 1000000000ULL, base = S / 120ULL;
	assert(fb_vsync_period_ns(false, 120u) == base);                     /* Wave-9 helper unchanged */
	assert(fb_vsync_period_ns(true, 120u) == 2000000000ULL);
	assert(fb_vsync_idle_period_ns(base, 0, ~0ULL, 30u) == base);       /* just presented */
	assert(fb_vsync_idle_period_ns(base, 3 * S, S, 30u) == base);       /* touched 1 s ago */
	assert(fb_vsync_idle_period_ns(base, 3 * S, ~0ULL, 30u) == S / 60ULL);
	assert(fb_vsync_idle_period_ns(base, 6 * S, ~0ULL, 30u) == S / 30ULL);
	assert(fb_vsync_idle_period_ns(base, 6 * S, ~0ULL, 0u) == base);    /* off */
	assert(fb_vsync_idle_period_ns(base, 6 * S, ~0ULL, 5u) == S / 20ULL);   /* clamp 20 */
	assert(fb_vsync_idle_period_ns(base, 6 * S, ~0ULL, 500u) == base);      /* clamp 120 -> never faster than base */
	assert(fb_vsync_idle_period_ns(base, 3 * S, ~0ULL, 90u) == S / 90ULL);  /* idle_hz > 60: no 60 Hz step below it */
	assert(fb_vsync_idle_period_ns(S / 60ULL, 6 * S, ~0ULL, 90u) == S / 60ULL); /* fb_hz=60 panel: never faster */
	for (int i = 0; i < 100000; i++) {
		uint64_t b = S / (uint64_t)(1u + rnd() % 240u);
		uint64_t sp = ((uint64_t)rnd() << 16) % (20ULL * S), stt = ((uint64_t)rnd() << 16) % (20ULL * S);
		uint32_t hz = rnd() % 200u;
		uint64_t p = fb_vsync_idle_period_ns(b, sp, stt, hz);
		assert(p >= b);
		assert(p <= (S / 20ULL > b ? S / 20ULL : b));
		if (sp < 2ULL * S || stt < 2ULL * S || hz == 0u) assert(p == b);
	}
	/* 10 s static picture after a swap: VSync messages to backboardd */
	uint64_t t = 0, n_leg = 0, n_v54 = 0;
	for (t = 0; t < 10ULL * S; t += base) n_leg++;
	for (t = 0; t < 10ULL * S;) { t += fb_vsync_idle_period_ns(base, t, ~0ULL, 30u); n_v54++; }
	printf("    vsync: 10 s static lit picture: legacy %llu VSync wakes -> v54 %llu\n",
	    (unsigned long long)n_leg, (unsigned long long)n_v54);
	assert(n_leg >= 1199u && n_leg <= 1201u);
	assert(n_v54 >= 560u && n_v54 <= 580u);                              /* 240 + 180 + 150 */
	/* a clock ticking at 30 fps keeps the panel rate (content-driven, nothing to slow) */
	uint64_t last_p = 0, n_clock = 0;
	for (t = 0; t < 10ULL * S;) {
		if (t - last_p >= S / 30ULL) last_p = t;
		t += fb_vsync_idle_period_ns(base, t - last_p, ~0ULL, 30u); n_clock++;
	}
	assert(n_clock >= 1199u && n_clock <= 1201u);
	/* Wave-58: 1-4 Hz untouched overlay (even 2-frame CA commit pairs) allows ProMotion step-down; touch & >=4 consecutive >=4.5 Hz stay 120 Hz */
	uint32_t st = 0u;
	assert(!fb_present_is_active_motion_w58(500000000ULL, 3ULL * S, &st) && st == 0u);  /* 2 Hz untouched overlay */
	assert(!fb_present_is_active_motion_w58(16000000ULL, 3ULL * S, &st) && st == 1u);   /* 2nd frame of CA commit pair */
	assert(!fb_present_is_active_motion_w58(500000000ULL, 4ULL * S, &st) && st == 0u);  /* next 2 Hz tick resets streak */
	assert(fb_present_is_active_motion_w58(500000000ULL, 1ULL * S, &st));               /* touched <2 s ago -> immediate */
	st = 0u;
	assert(!fb_present_is_active_motion_w58(33333333ULL, 10ULL * S, &st));
	assert(!fb_present_is_active_motion_w58(33333333ULL, 10ULL * S, &st));
	assert(!fb_present_is_active_motion_w58(33333333ULL, 10ULL * S, &st));
	assert(fb_present_is_active_motion_w58(33333333ULL, 10ULL * S, &st));               /* 4th consecutive 30fps frame -> active */
}

int main(void) {
	test_c4_floors();
	test_c4_timeline();
	test_sched_equivalence();
	test_sched_pingpong();
	test_vsync();
	printf("V54_BRIGHT_POWER_HOST_ALL_PASS\n");
	return 0;
}
"""


def test_c() -> None:
    psci = PSCI_C.read_text(encoding="utf-8")
    idle = IDLE_C.read_text(encoding="utf-8")
    fb = FB_CPP.read_text(encoding="utf-8")
    h1 = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    oryon = between(idle, "/* ---- Pure Oryon Prime-aware idle CPU selection", "/* ---- End pure Oryon Prime-aware idle CPU selection")
    sticky = between(idle, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    vs = between(fb, "/* ---- Pure VSync period helper", "/* ---- End pure VSync period helper")
    vs54 = between(fb, "/* ---- Pure v54 VSync idle-cadence helper", "/* ---- End pure v54 VSync idle-cadence helper")
    vs58 = between(fb, "/* ---- Pure Wave-58 low-rate overlay VSync idle resilience", "/* ---- End pure Wave-58 low-rate overlay VSync idle resilience")
    src = (HARNESS.replace("@H1@", h1).replace("@ORYON@", oryon).replace("@STICKY@", sticky)
           .replace("@VSYNC@", vs).replace("@VSYNC54@", vs54 + "\n" + vs58))
    cc = os.environ.get("CC", "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else "clang")
    with tempfile.TemporaryDirectory(prefix="v54_bright_") as td:
        c = Path(td) / "t.c"
        b = Path(td) / "t"
        c.write_text(src, encoding="utf-8", newline="\n")
        cmd = [cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
               "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
               str(c), "-o", str(b)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout, r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
        r = subprocess.run([str(b)], capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        if r.returncode != 0:
            print(r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
    print("  [2/2] C ASan+UBSan: C4 floors/timeline, CL5 prime-only, sched equivalence 200k + ping-pong, VSync 100k PASS")


def main() -> None:
    print(f"=== v54 bright-screen power host checks (repo={ROOT}) ===")
    test_static()
    test_c()
    print("=== ALL v54 BRIGHT POWER HOST CHECKS PASS ===")


if __name__ == "__main__":
    main()
