#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J v57 Hazard A+B 120Hz wake-to-first-frame patch:

  Hazard A (patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c):
    - Moves post-SLPOUT 120 Hz TE verification (`panel_verify_120hz_locked`, 100 ms IOSleep under
      panel_lock) to an asynchronous thread_call (`panel_verify_120hz_cb`, +100 ms deadline)
      guarded by atomic generation counter `panel_wake_gen` + `panel_off` + `panel_shutting_down`.
    - Eliminates 100 ms synchronous block inside backboardd's `kFBMethodRequestPowerChange(1)`
      and frees `panel_lock` immediately for CoreBrightness fade-in & `hakios_fb_panel_wake()`.
    - Rollback tunable: `fb_wake_async_verify=0` (default 1, 0 B cmdline).

  Hazard B (patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp):
    - `hakios_fb_panel_wake()` refreshes `gFBLastPresentAbs = now` and clears `gFBVsyncSlowed = 0`
      so lock-button wake after >=2-5s dark starts immediately at full 120 Hz (not 60/30 Hz).
    - `wakeVSyncOnPanelOn()` uses `fb_vsync_wake_deadline_ticks(now, fVSyncLastSent, period, 1 ms)`
      so the first post-wake VSync fires in 1 ms whenever >=1 full period has elapsed since the
      last delivered VSync (strictly guaranteeing `delivered - prev_delivered >= period` for
      DisplayLinkResampler safety), cutting up to 32.3 ms (~3.9 120 Hz frames) off first VSync.
    - Eliminates redundant duplicate `armVSync()` in `kFBMethodRequestPowerChange(1)`.
    - Rollback tunable: `fb_wake_fast_vsync=0` (default 1, 0 B cmdline).

Usage: python3 scripts/kernel/test_fb_wake_v57_host.py [repo_root]
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
DPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
FB_CPP = ROOT / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
SELF = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def find_cc() -> str:
    env_cc = os.environ.get("CC")
    if env_cc:
        return env_cc
    for cand in ("/usr/bin/clang", "clang", "gcc"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No C compiler found")


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (DPU_C, FB_CPP, SELF):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    dpu = DPU_C.read_text(encoding="utf-8")
    fb = FB_CPP.read_text(encoding="utf-8")

    # Hazard A static invariants
    assert "#include <kern/thread_call.h>" in dpu
    a_pure = between(
        dpu,
        "/* ---- Pure v57 async 120Hz wake-verify & rate helpers",
        "/* ---- End pure v57 async 120Hz wake-verify & rate helpers",
    )
    a_nc = strip_c_comments(a_pure)
    assert "float" not in a_nc and "double" not in a_nc, "FP_ARITH=0 violated in DPU helper"
    assert 'TUNABLE(uint32_t, panel_wake_async_verify, "fb_wake_async_verify", 1)' in dpu
    assert "panel_verify_120hz_cb(" in dpu
    assert "panel_verify_async_arm_locked(" in dpu
    assert "panel_verify_120hz_schedule_async(" in dpu
    assert "thread_call_enter1_delayed(panel_verify_call" in dpu
    # Verify panel_verify_120hz_schedule_async runs strictly AFTER lck_mtx_unlock(&panel_lock) and wake fanout
    pwr = between(dpu, "bool\nhakios_dada_panel_power(bool on)\n{", "\n/*\n * Irreversible orderly shutdown")
    i_unlock = pwr.find("lck_mtx_unlock(&panel_lock);")
    i_fanout = pwr.find("redwood_rm_fan_panel_wake();")
    i_sched = pwr.find("panel_verify_120hz_schedule_async(async_verify_gen);")
    assert 0 <= i_unlock < i_fanout < i_sched, "Async verify must schedule strictly outside panel_lock after fanout"
    # Verify recovery measurement runs outside panel_lock and aborts on shutdown
    cb = between(dpu, "static void\npanel_verify_120hz_cb(", "\nstatic bool\npanel_verify_async_arm_locked(")
    i_cb_unlock = cb.rfind("lck_mtx_unlock(&panel_lock);")
    i_cb_meas = cb.find("intf1_measure_100ms();")
    assert 0 <= i_cb_unlock < i_cb_meas, "Recovery 100ms verify must run outside panel_lock"
    assert "if (hakios_dada_panel_is_shutting_down()) {" in cb

    # Hazard B static invariants
    b_pure = between(
        fb,
        "/* ---- Pure v57 panel-wake VSync first-tick deadline helper",
        "/* ---- End pure v57 panel-wake VSync first-tick deadline helper",
    )
    b_nc = strip_c_comments(b_pure)
    assert "float" not in b_nc and "double" not in b_nc, "FP_ARITH=0 violated in FB helper"
    assert 'TUNABLE(uint32_t, gFBWakeFastVsync, "fb_wake_fast_vsync", 1)' in fb
    assert "uint64_t                fVSyncLastSent;" in fb
    wake_fn = between(fb, 'extern "C" void\nhakios_fb_panel_wake(void)\n{', "\n/*\n * v54: the VSync clock")
    assert "__atomic_store_n(&gFBLastPresentAbs, mach_absolute_time(), __ATOMIC_RELAXED);" in wake_fn
    assert "__atomic_store_n(&gFBVsyncSlowed, 0u, __ATOMIC_RELEASE);" in wake_fn
    assert wake_fn.find("gFBLastPresentAbs") < wake_fn.find("IOLockLock(gFBClientsLock);")
    wake_client = between(fb, "IOMobileFramebufferUserClient::wakeVSyncOnPanelOn(void)\n{", '\nextern "C" void hakios_fb_panel_wake')
    assert "fb_vsync_wake_deadline_ticks(now, fVSyncLastSent, period, lead)" in wake_client
    vs_fn = between(fb, "IOMobileFramebufferUserClient::vsync(void)\n{", "\nIOReturn\nIOMobileFramebufferUserClient::externalMethod")
    assert "fVSyncLastSent = now;" in vs_fn
    rpc = between(fb, "case kFBMethodRequestPowerChange:", "case kFBMethodSwapCancel:")
    assert "armVSync();" not in rpc, "Duplicate armVSync() in kFBMethodRequestPowerChange must be removed"
    assert "bool wasOff = hakios_dada_panel_is_off();" in rpc

    print("  [1/2] Static pure-LF, FP_ARITH=0, lock-order & Hazard A+B wiring invariants PASS")


HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

@A_PURE@

@VSYNC_BASE@
@VSYNC_V54@
@B_PURE@

static uint32_t rng_st = 0x57fa5721u;
static uint32_t rnd32(void) {
	rng_st = rng_st * 1664525u + 1013904223u;
	return rng_st >> 8;
}

/* ================= Hazard A: async 120 Hz verify gating & rate math ================= */
static void test_hazard_a_verify_pure(void) {
	/* Gating matrix: only runs when lit, not shutting down, dsi ready, non-zero matching gen */
	assert(dada_dpu_verify_120hz_should_run(false, false, true, 1u, 1u) == true);
	assert(dada_dpu_verify_120hz_should_run(true, false, true, 1u, 1u) == false);   /* panel turned off */
	assert(dada_dpu_verify_120hz_should_run(false, true, true, 1u, 1u) == false);   /* shutting down */
	assert(dada_dpu_verify_120hz_should_run(false, false, false, 1u, 1u) == false); /* dsi not mapped */
	assert(dada_dpu_verify_120hz_should_run(false, false, true, 2u, 1u) == false);  /* stale generation */
	assert(dada_dpu_verify_120hz_should_run(false, false, true, 0u, 0u) == false);  /* gen 0 invalid */
	assert(dada_dpu_verify_120hz_should_run(false, false, true, 0xffffffffu, 0xffffffffu) == true);

	/* Rate threshold: 90 Hz cutoff separates 120 Hz (~12 frames/100ms) from 60 Hz (~6 frames/100ms) */
	assert(dada_dpu_verify_120hz_rate_ok(12u, 100u) == true);
	assert(dada_dpu_verify_120hz_rate_ok(9u, 100u) == true);
	assert(dada_dpu_verify_120hz_rate_ok(8u, 100u) == false);
	assert(dada_dpu_verify_120hz_rate_ok(6u, 100u) == false);   /* dropped to 60 Hz -> recover! */
	assert(dada_dpu_verify_120hz_rate_ok(0u, 100u) == false);   /* stalled -> recover! */
	assert(dada_dpu_verify_120hz_rate_ok(0u, 20u) == true);     /* <40ms too early -> never false recover */
	assert(dada_dpu_verify_120hz_rate_ok(14u, 120u) == true);   /* timer jitter +20ms at 120 Hz -> ok */
	assert(dada_dpu_verify_120hz_rate_ok(7u, 120u) == false);   /* timer jitter +20ms at 60 Hz -> recover */
	assert(dada_dpu_verify_120hz_rate_ok(240u, 5000u) == true); /* clamped elapsed_ms=2000 -> no overflow */

	/* 100k fuzz: exact monotonicity & zero overflow */
	for (int i = 0; i < 100000; i++) {
		uint32_t df = rnd32() % 500u;
		uint64_t ms = (uint64_t)(rnd32() % 3000u);
		bool ok = dada_dpu_verify_120hz_rate_ok(df, ms);
		if (ms < 40u) {
			assert(ok == true);
		} else {
			uint64_t cms = ms > 2000u ? 2000u : ms;
			assert(ok == ((uint64_t)df * 100u >= 9u * cms));
		}
	}
}

/* ================= Hazard B: wake VSync deadline & DisplayLinkResampler safety ================= */
static void test_hazard_b_vsync_wake(void) {
	const uint64_t MS = 1000000ULL;
	const uint64_t P120 = 1000000000ULL / 120ULL; /* 8,333,333 ns */
	const uint64_t P60 = 1000000000ULL / 60ULL;
	const uint64_t P240 = 1000000000ULL / 240ULL;
	const uint64_t LEAD = FB_VSYNC_WAKE_LEAD_NS;  /* 1,000,000 ns */

	/* 1. Boot initial arm (last_sent == 0) keeps exact now + period */
	assert(fb_vsync_wake_deadline_ticks(100ULL * MS, 0ULL, P120, LEAD) == 100ULL * MS + P120);

	/* 2. Power-button wake after dark (last_sent 500 ms ago): fires in 1 ms, NOT 33.3 ms or 8.33 ms! */
	uint64_t now = 6000ULL * MS;
	uint64_t dl = fb_vsync_wake_deadline_ticks(now, 5500ULL * MS, P120, LEAD);
	assert(dl == now + LEAD);
	assert(dl - 5500ULL * MS >= P120);

	/* 3. Touch-kick from 30 Hz idle 12 ms after last VSync (>= 1 period elapsed): fires in 1 ms */
	dl = fb_vsync_wake_deadline_ticks(1000ULL * MS + 12ULL * MS, 1000ULL * MS, P120, LEAD);
	assert(dl == 1013ULL * MS);
	assert(dl - 1000ULL * MS >= P120);

	/* 4. Touch-kick from 30 Hz idle only 2 ms after last VSync (< 1 period): locks to last_sent + P120 */
	dl = fb_vsync_wake_deadline_ticks(1000ULL * MS + 2ULL * MS, 1000ULL * MS, P120, LEAD);
	assert(dl == 1000ULL * MS + P120);
	assert(dl - 1000ULL * MS == P120); /* NEVER crowds below 8.33 ms! */

	/* 5. Boundary: exact 1 period elapsed -> fires in 1 ms */
	dl = fb_vsync_wake_deadline_ticks(1000ULL * MS + P120, 1000ULL * MS, P120, LEAD);
	assert(dl == 1000ULL * MS + P120 + LEAD);

	/* 6. Fast-lead cap at period/4 (240 Hz period = 4.16 ms -> cap <= 1.04 ms; tiny period = 2 ms -> cap 500 us) */
	assert(fb_vsync_wake_deadline_ticks(50ULL * MS, 10ULL * MS, 2ULL * MS, LEAD) == 50ULL * MS + 500000ULL);
	assert(fb_vsync_wake_deadline_ticks(50ULL * MS, 10ULL * MS, P240, LEAD) == 50ULL * MS + LEAD);
	assert(fb_vsync_wake_deadline_ticks(50ULL * MS, 10ULL * MS, P60, LEAD) == 50ULL * MS + LEAD);

	/* 7. 100k fuzz: strict DisplayLinkResampler invariants */
	for (int i = 0; i < 100000; i++) {
		uint32_t hz = 30u + (rnd32() % 211u);
		uint64_t p = 1000000000ULL / (uint64_t)hz;
		uint64_t last = (uint64_t)(rnd32() % 1000000u) * 1000ULL + 1ULL;
		uint64_t delta = (uint64_t)(rnd32() % 50000u) * 1000ULL;
		uint64_t cur = last + delta;
		uint64_t d = fb_vsync_wake_deadline_ticks(cur, last, p, LEAD);
		assert(d >= cur);
		assert(d - last >= p);          /* NEVER closer than 1 full refresh to previous VSync */
		assert(d - cur <= p);           /* NEVER waits longer than 1 refresh */
		if (delta >= p) {
			uint64_t cap = LEAD > p / 4u ? p / 4u : LEAD;
			assert(d == cur + cap);
		}
	}
}

/* ================= Combined E2E Wake Simulation (v56 vs v57) ================= */
static void test_combined_wake_e2e_sim(void) {
	const uint64_t MS = 1000000ULL;
	const uint64_t S = 1000000000ULL;
	const uint64_t P120 = S / 120ULL; /* 8.333 ms */

	/* Compare lock-button wake after 1s, 3s, 10s, 600s dark */
	const uint64_t dark_secs[] = { 1u, 3u, 10u, 600u };
	for (unsigned k = 0; k < sizeof(dark_secs) / sizeof(dark_secs[0]); k++) {
		uint64_t dark_ns = dark_secs[k] * S;
		uint64_t last_present = 10ULL * S;
		uint64_t last_touch = 10ULL * S;
		uint64_t wake_at = last_present + dark_ns;
		uint64_t last_vsync = wake_at - 400ULL * MS;

		/* v56 baseline:
		 *   - panel_power(true) holds panel_lock for SLPOUT(101)+DISPON(21)+verify(100) = 222 ms
		 *   - hakios_fb_panel_wake() leaves gFBLastPresentAbs stale -> armVSync computes 60/30 Hz! */
		uint64_t v56_ioctl_ms = 122u + 100u;
		uint64_t v56_t_wake = wake_at + v56_ioctl_ms * MS;
		uint64_t v56_first_vsync_ns = fb_vsync_idle_period_ns(P120, v56_t_wake - last_present,
		    v56_t_wake - last_touch, 30u);
		uint64_t v56_total_us = v56_ioctl_ms * 1000u + v56_first_vsync_ns / 1000u;

		/* v57 (Hazard A + B):
		 *   - panel_power(true) schedules async 100ms verify -> returns at 122 ms
		 *   - hakios_fb_panel_wake() refreshes gFBLastPresentAbs = now & clears gFBVsyncSlowed
		 *   - first VSync fires in 1 ms via fb_vsync_wake_deadline_ticks, next tick at full 120 Hz! */
		uint64_t v57_ioctl_ms = 122u;
		uint64_t v57_t_wake = wake_at + v57_ioctl_ms * MS;
		uint64_t v57_last_present = v57_t_wake; /* refreshed by hakios_fb_panel_wake() */
		uint64_t v57_dl = fb_vsync_wake_deadline_ticks(v57_t_wake, last_vsync, P120, FB_VSYNC_WAKE_LEAD_NS);
		uint64_t v57_next_period = fb_vsync_idle_period_ns(P120, v57_dl - v57_last_present,
		    v57_dl - last_touch, 30u);
		uint64_t v57_total_us = v57_ioctl_ms * 1000u + (v57_dl - v57_t_wake) / 1000u;

		assert(v57_next_period == P120); /* Tick 2 stays locked at 120 Hz (zero 30/60 Hz drop!) */
		assert(v57_total_us + 107000u <= v56_total_us);
		if (dark_secs[k] >= 5u) {
			assert(v56_first_vsync_ns == S / 30ULL);  /* proves v56 30 Hz wake bug */
			assert(v56_total_us - v57_total_us >= 132000u); /* >= 132 ms faster! */
		}
		printf("    wake after %3llus dark: v56=%llu.%01llu ms (1st_vsync=%llu.%01llu ms) -> "
		       "v57=%llu.%01llu ms (1st_vsync=%llu.%01llu ms, saved=%llu.%01llu ms)\n",
		       (unsigned long long)dark_secs[k],
		       (unsigned long long)(v56_total_us / 1000u), (unsigned long long)((v56_total_us % 1000u) / 100u),
		       (unsigned long long)(v56_first_vsync_ns / 1000000u), (unsigned long long)((v56_first_vsync_ns % 1000000u) / 100000u),
		       (unsigned long long)(v57_total_us / 1000u), (unsigned long long)((v57_total_us % 1000u) / 100u),
		       (unsigned long long)((v57_dl - v57_t_wake) / 1000000u), (unsigned long long)(((v57_dl - v57_t_wake) % 1000000u) / 100000u),
		       (unsigned long long)((v56_total_us - v57_total_us) / 1000u), (unsigned long long)(((v56_total_us - v57_total_us) % 1000u) / 100u));
	}

	/* 10,000-cycle rapid off/on/shutdown race stress for async verify gen counter */
	uint32_t wake_gen = 0u, armed_gen = 0u, ok_cnt = 0u, rec_cnt = 0u, skip_cnt = 0u;
	bool panel_off = true, shutting_down = false;
	for (int cyc = 0; cyc < 10000; cyc++) {
		/* Wake */
		panel_off = false;
		if (++wake_gen == 0u) ++wake_gen;
		armed_gen = wake_gen;
		uint32_t cb_param = armed_gen;
		/* Random race before callback fires: 25% turn off again, 10% bounce off->on, 5% shutdown */
		uint32_t r = rnd32() % 100u;
		if (r < 25u) {
			panel_off = true;
			++wake_gen;
		} else if (r < 35u) {
			panel_off = true; ++wake_gen;
			panel_off = false; if (++wake_gen == 0u) ++wake_gen;
			armed_gen = wake_gen;
		} else if (r < 40u) {
			shutting_down = true;
			++wake_gen;
		}
		/* Stale or live callback fires */
		if (!dada_dpu_verify_120hz_should_run(panel_off, shutting_down, true, wake_gen, cb_param) ||
		    armed_gen != cb_param) {
			skip_cnt++;
		} else {
			/* 98% normal 120 Hz (11-12 frames / 100ms), 2% dropped 60 Hz (6 frames / 100ms) */
			uint32_t df = (rnd32() % 50u == 0u) ? 6u : (11u + (rnd32() % 2u));
			if (dada_dpu_verify_120hz_rate_ok(df, 100u)) ok_cnt++;
			else rec_cnt++;
		}
		shutting_down = false;
	}
	assert(skip_cnt >= 3500u && ok_cnt >= 5500u && rec_cnt >= 50u);
	assert(skip_cnt + ok_cnt + rec_cnt == 10000u);
	printf("    10k wake-race sim: ok=%u recover=%u stale_skipped=%u (0 stale MMIO writes)\n",
	       ok_cnt, rec_cnt, skip_cnt);
}

int main(void) {
	test_hazard_a_verify_pure();
	test_hazard_b_vsync_wake();
	test_combined_wake_e2e_sim();
	printf("V57_FB_WAKE_HOST_ALL_PASS\n");
	return 0;
}
"""


def test_c_asan() -> None:
    dpu = DPU_C.read_text(encoding="utf-8")
    fb = FB_CPP.read_text(encoding="utf-8")
    a_pure = between(
        dpu,
        "/* ---- Pure v57 async 120Hz wake-verify & rate helpers",
        "/* ---- End pure v57 async 120Hz wake-verify & rate helpers",
    )
    vs_base = between(fb, "/* ---- Pure VSync period helper", "/* ---- End pure VSync period helper")
    vs_v54 = between(fb, "/* ---- Pure v54 VSync idle-cadence helper", "/* ---- End pure v54 VSync idle-cadence helper")
    b_pure = between(
        fb,
        "/* ---- Pure v57 panel-wake VSync first-tick deadline helper",
        "/* ---- End pure v57 panel-wake VSync first-tick deadline helper",
    )
    src = (
        HARNESS.replace("@A_PURE@", a_pure)
        .replace("@VSYNC_BASE@", vs_base)
        .replace("@VSYNC_V54@", vs_v54)
        .replace("@B_PURE@", b_pure)
    )
    cc = find_cc()
    with tempfile.TemporaryDirectory(prefix="v57_fb_wake_") as td:
        c = Path(td) / "t.c"
        exe = Path(td) / "t"
        c.write_text(src, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
            str(c), "-o", str(exe),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout, r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
        r = subprocess.run([str(exe)], capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        if r.returncode != 0:
            print(r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
        assert "V57_FB_WAKE_HOST_ALL_PASS" in r.stdout
    print("  [2/2] C ASan+UBSan: Hazard A 100k fuzz + Hazard B 100k fuzz + 10k wake-race E2E PASS")


def main() -> int:
    print(f"=== v57 120Hz panel-wake & VSync host checks (repo={ROOT}) ===")
    test_static_invariants()
    test_c_asan()
    print("=== ALL v57 FB WAKE HOST CHECKS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
