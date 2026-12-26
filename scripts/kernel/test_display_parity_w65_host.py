#!/usr/bin/env python3
"""Wave-65 Host ASan+UBSan+TSan Verification Suite for NX789J Display Stock Parity (P2-6):
  1. Pure-LF (CR=0), FP_ARITH=0, zero forbidden tokens, and static wiring invariants across
     hakios_dada_dpu.c, MiniIOMobileFramebuffer.cpp, and redwood_sensors.c.
  2. Dual-compiler (clang + gcc) ASan+UBSan functional + 20,000-iteration fuzz verification:
     - Flicker-free command-mode DPU static autorefresh divider (120->60->30 Hz, 90->45->30 Hz, 60->30 Hz).
     - Eye-care dark-tail DBV remap [16..96] -> [4..96] (strict monotonicity, exact identity >=96).
     - Stock BF237_RM692H5 DDIC smooth dimming (0x53=0x28 normal / 0x20 HBM/off) & ACL (0x55=0x10/13/12/11).
     - Live 60/90/120 Hz TE VSync counter scaling (dpu_w65_vsync_cnt_for_hz).
     - Outdoor sunlight HBM overdrive state machine (15k/10k lux dwell+hysteresis, 3516..4064 DBV curve,
       user manual dim-down override <2200, 42C batt / 65C SoC hard thermal cap + hysteresis release,
       10-min OLED burn-in endurance cap to 3700 DBV).
  3. Clang ThreadSanitizer (TSan) 3-thread concurrent race stress testing atomic AR divider
     drop/snap/pause arbitration and ALS -> HBM worker handoff (zero data races).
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
SNS_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c"
SELF = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (DPU_C, FB_CPP, SNS_C, SELF):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token found in {p}"

    dpu = DPU_C.read_text(encoding="utf-8")
    fb = FB_CPP.read_text(encoding="utf-8")
    sns = SNS_C.read_text(encoding="utf-8")

    pure = between(
        dpu,
        "/* ---- Pure Wave-65 display parity helpers",
        "/* ---- End pure Wave-65 display parity helpers",
    )
    nc = strip_c_comments(pure)
    assert "float" not in nc and "double" not in nc, "FP_ARITH=0 violated in Wave-65 pure helpers"

    # Stock BF237_RM692H5 timing tables & sysctls
    assert "nx789j_60hz_cmds[72][2]" in dpu and "{0x2f,0x07}" in dpu
    assert "nx789j_90hz_cmds[64][2]" in dpu and "{0x2f,0x06}" in dpu
    assert "nx789j_120hz_cmds[72][2]" in dpu and "{0x2f,0x05}" in dpu
    assert "LCK_SPIN_DECLARE(dpu_ar_lock, &panel_group);" in dpu
    for oid in (
        "nx789j_dpu_idle_drop",
        "nx789j_panel_dim",
        "nx789j_panel_acl",
        "nx789j_panel_low_floor",
        "nx789j_panel_hbm",
        "nx789j_panel_hz",
        "nx789j_disp_w65_stats",
    ):
        assert f"OID_AUTO, {oid}" in dpu, f"Missing sysctl {oid}"

    # Verify AR snap happens before flush_taken in both scanout paths and touch/present/armVSync
    assert "hakios_dada_dpu_snap_active_ar(" in fb
    assert "hakios_dada_dpu_set_idle_cadence(period_ns, base_ns);" in fb
    assert "hakios_fb_set_active_hz(" in fb
    assert "hakios_dada_panel_als_lux_hint(lux_m, now_ms);" in sns

    # Verify AR resume always normalizes frame_count back to 1x (never stuck at 30 Hz on wake)
    res_fn = between(dpu, "static void\npanel_resume_ar_locked(void)", "\n/*\n * Run COUNT DCS")
    assert "(panel_saved_ar & ~0xffffu) | 1u" in res_fn
    assert "dpu_ar_cur_div, 1u" in res_fn

    print("  [1/3] Static pure-LF, FP_ARITH=0, stock DCS tables & Wave-65 wiring invariants PASS")


HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

@W65_PURE@

static uint32_t rng_st = 0x65d15b01u;
static uint32_t rnd32(void) {
	rng_st = rng_st * 1664525u + 1013904223u;
	return rng_st >> 8;
}

static void test_idle_ar_div(void) {
	const uint64_t S = 1000000000ULL;
	const uint64_t P120 = S / 120ULL;
	const uint64_t P90 = S / 90ULL;
	const uint64_t P60 = S / 60ULL;
	const uint64_t P30 = S / 30ULL;

	/* 120 Hz base -> 1 (120Hz), 2 (60Hz), 4 (30Hz) */
	assert(dpu_w65_idle_ar_div(1u, 120u, P120, P120, false, false) == 1u);
	assert(dpu_w65_idle_ar_div(1u, 120u, P60,  P120, false, false) == 2u);
	assert(dpu_w65_idle_ar_div(1u, 120u, P30,  P120, false, false) == 4u);
	assert(dpu_w65_idle_ar_div(1u, 120u, S / 20ULL, P120, false, false) == 4u); /* clamped to 4 (30 Hz) */
	assert(dpu_w65_idle_ar_div(0u, 120u, P30,  P120, false, false) == 1u);      /* disabled */
	assert(dpu_w65_idle_ar_div(1u, 120u, P30,  P120, true,  false) == 1u);      /* panel off */
	assert(dpu_w65_idle_ar_div(1u, 120u, P30,  P120, false, true)  == 1u);      /* shutting down */

	/* 90 Hz base -> 1 (90Hz), 2 (45Hz), 3 (30Hz) */
	assert(dpu_w65_idle_ar_div(1u, 90u, P90, P90, false, false) == 1u);
	assert(dpu_w65_idle_ar_div(1u, 90u, S / 45ULL, P90, false, false) == 2u);
	assert(dpu_w65_idle_ar_div(1u, 90u, P30, P90, false, false) == 3u);

	/* 60 Hz base -> 1 (60Hz), 2 (30Hz) */
	assert(dpu_w65_idle_ar_div(1u, 60u, P60, P60, false, false) == 1u);
	assert(dpu_w65_idle_ar_div(1u, 60u, P30, P60, false, false) == 2u);
	assert(dpu_w65_idle_ar_div(1u, 60u, S / 20ULL, P60, false, false) == 2u);

	/* Wave-65b self-driving DPU idle cadence (overlay/FPSMeter resilient!) */
	assert(dpu_w65_self_idle_div(1u, 120u, 500ULL, 60000ULL, 500ULL, false, false) == 1u);
	assert(dpu_w65_self_idle_div(1u, 120u, 1999ULL, 60000ULL, 10000ULL, false, false) == 1u);
	assert(dpu_w65_self_idle_div(1u, 120u, 2500ULL, 60000ULL, 2500ULL, false, false) == 2u);
	assert(dpu_w65_self_idle_div(1u, 120u, 6000ULL, 60000ULL, 6000ULL, false, false) == 4u);
	assert(dpu_w65_self_idle_div(1u, 120u, 10000ULL, 100ULL, 10000ULL, false, false) == 2u);
	struct dpu_w65_flip_tracker tr;
	memset(&tr, 0, sizeof(tr));
	assert(dpu_w65_track_flip(&tr, 1000ULL) == 2u);
	for (uint64_t t = 1070ULL; t <= 8000ULL; t += 70ULL) {
		assert(dpu_w65_track_flip(&tr, t) == 0u);
	}
	assert(tr.last_active_ms == 1000ULL);
	assert(dpu_w65_track_flip(&tr, 8033ULL) == 0u);
	assert(dpu_w65_track_flip(&tr, 8066ULL) == 0u);
	assert(dpu_w65_track_flip(&tr, 8099ULL) == 1u);
	assert(tr.last_mod_ms == 8099ULL);
	assert(dpu_w65_track_flip(&tr, 8115ULL) == 0u);
	assert(dpu_w65_track_flip(&tr, 8131ULL) == 0u);
	assert(dpu_w65_track_flip(&tr, 8147ULL) == 2u);
	assert(tr.last_active_ms == 8147ULL);
}

static void test_low_floor_and_dcs_tables(void) {
	/* Eye-care dark tail [16..96] -> [4..96], strictly monotone, exact identity >=96 */
	assert(dpu_w65_low_floor_dbv(0u, true) == 0u);
	assert(dpu_w65_low_floor_dbv(1u, true) == 4u);
	assert(dpu_w65_low_floor_dbv(16u, true) == 4u);
	assert(dpu_w65_low_floor_dbv(96u, true) == 96u);
	assert(dpu_w65_low_floor_dbv(900u, true) == 900u);
	assert(dpu_w65_low_floor_dbv(1500u, true) == 1500u);
	assert(dpu_w65_low_floor_dbv(3515u, true) == 3515u);
	assert(dpu_w65_low_floor_dbv(9999u, true) == 3515u);

	uint32_t prev = dpu_w65_low_floor_dbv(16u, true);
	for (uint32_t d = 17u; d <= 3515u; d++) {
		uint32_t cur = dpu_w65_low_floor_dbv(d, true);
		assert(cur > prev);
		if (d >= 96u) {
			assert(cur == d);
		}
		prev = cur;
	}
	/* Legacy mode preserves exact [16..3515] clamp */
	assert(dpu_w65_low_floor_dbv(16u, false) == 16u);
	assert(dpu_w65_low_floor_dbv(50u, false) == 50u);

	/* Stock RM692H5 DIM & ACL bytes */
	assert(dpu_w65_dim_cmd_byte(true, false) == 0x28u);
	assert(dpu_w65_dim_cmd_byte(true, true)  == 0x20u); /* HBM forces 0x20 */
	assert(dpu_w65_dim_cmd_byte(false, false) == 0x20u);
	assert(dpu_w65_acl_cmd_byte(0u) == 0x10u);
	assert(dpu_w65_acl_cmd_byte(1u) == 0x13u);
	assert(dpu_w65_acl_cmd_byte(2u) == 0x12u);
	assert(dpu_w65_acl_cmd_byte(3u) == 0x11u);
	assert(dpu_w65_acl_cmd_byte(99u) == 0x10u);

	/* TE VSync counter scaling (upper flags preserved) */
	uint32_t saved = 0x00180078u; /* cnt=120 at 60 Hz */
	assert(dpu_w65_vsync_cnt_for_hz(saved, 60u)  == 0x00180078u);
	assert(dpu_w65_vsync_cnt_for_hz(saved, 90u)  == 0x00180050u); /* 80 */
	assert(dpu_w65_vsync_cnt_for_hz(saved, 120u) == 0x0018003cu); /* 60 */
}

static void test_hbm_state_machine(void) {
	struct dpu_w65_hbm_state st;
	memset(&st, 0, sizeof(st));

	/* 1. Indoor brightness never triggers HBM */
	assert(dpu_w65_hbm_eval(&st, 2u, 500000u, 3515u, 300, 420, false, 1000ULL) == 0u);
	assert(!st.active);

	/* 2. Outdoor sunlight (>=15,000 lux) requires 2 s dwell + user_dbv >= 2400 */
	assert(dpu_w65_hbm_eval(&st, 2u, 25000000u, 1200u, 320, 450, false, 2000ULL) == 0u); /* user dimmed -> blocked */
	assert(dpu_w65_hbm_eval(&st, 2u, 25000000u, 3000u, 320, 450, false, 3000ULL) == 0u); /* dwell start */
	assert(dpu_w65_hbm_eval(&st, 2u, 25000000u, 3000u, 320, 450, false, 4500ULL) == 0u); /* 1.5s < 2.0s */
	uint32_t b1 = dpu_w65_hbm_eval(&st, 2u, 25000000u, 3000u, 320, 450, false, 5000ULL);  /* 2.0s -> enter! */
	assert(st.active && st.enter_cnt == 1u && b1 > 3515u && b1 < NX789J_BL_HBM_MAX);

	/* 3. Peak sunlight 60,000 lux -> exact stock 0x0fe0 (4064) */
	uint32_t b2 = dpu_w65_hbm_eval(&st, 2u, 60000000u, 3515u, 330, 480, false, 6000ULL);
	assert(st.active && b2 == NX789J_BL_HBM_MAX);

	/* 4. Brief cloud dip to 12,000 lux (inside 10k..15k hysteresis deadband) keeps HBM active */
	assert(dpu_w65_hbm_eval(&st, 2u, 12000000u, 3515u, 330, 480, false, 10000ULL) == 3620u);
	assert(st.active);

	/* 5. Sustained <10,000 lux for 3 s exits cleanly */
	assert(dpu_w65_hbm_eval(&st, 2u, 5000000u, 3515u, 330, 480, false, 11000ULL) > 3515u);
	assert(dpu_w65_hbm_eval(&st, 2u, 5000000u, 3515u, 330, 480, false, 13500ULL) > 3515u);
	assert(dpu_w65_hbm_eval(&st, 2u, 5000000u, 3515u, 330, 480, false, 14000ULL) == 0u);
	assert(!st.active && st.exit_cnt == 1u);

	/* 6. Force mode (1) immediately drives 0x0fe0, steps down to 3700 after 10 min endurance, and trips on 42C batt */
	assert(dpu_w65_hbm_eval(&st, 1u, 10000u, 900u, 320, 450, false, 20000ULL) == NX789J_BL_HBM_MAX);
	assert(dpu_w65_hbm_eval(&st, 1u, 10000u, 900u, 320, 450, false, 20000ULL + 600000ULL) == NX789J_BL_HBM_THERM_HOLD);
	assert(dpu_w65_hbm_eval(&st, 1u, 10000u, 900u, 420, 450, false, 630000ULL) == 0u);
	assert(!st.active && st.therm_capped && st.therm_cap_cnt == 1u);
	/* Thermal hysteresis: stays capped at 40.5 C, releases at <= 39.5 C */
	assert(dpu_w65_hbm_eval(&st, 1u, 10000u, 900u, 405, 450, false, 631000ULL) == 0u);
	assert(dpu_w65_hbm_eval(&st, 1u, 10000u, 900u, 395, 450, false, 632000ULL) == NX789J_BL_HBM_MAX);

	/* 7. 20,000-iteration fuzz over arbitrary lux/temp/dbv/time */
	uint64_t t = 700000ULL;
	for (int i = 0; i < 20000; i++) {
		t += 100ULL + (rnd32() % 2500ULL);
		uint32_t mode = rnd32() % 3u;
		uint32_t lux = (rnd32() % 70000u) * 1000u;
		uint32_t udbv = rnd32() % 3600u;
		int32_t bdc = 250 + (int32_t)(rnd32() % 230u); /* 25.0..47.9 C */
		int32_t sdc = 350 + (int32_t)(rnd32() % 400u); /* 35.0..74.9 C */
		bool poff = (rnd32() % 10u) == 0u;
		uint32_t out = dpu_w65_hbm_eval(&st, mode, lux, udbv, bdc, sdc, poff, t);
		assert(out == 0u || (out >= 3516u && out <= NX789J_BL_HBM_MAX));
		if (poff || mode == 0u || bdc >= 420 || sdc >= 650) {
			assert(out == 0u);
		}
		uint32_t div = dpu_w65_idle_ar_div(rnd32() % 2u, (rnd32() % 3u == 0u) ? 60u : ((rnd32() % 2u) ? 90u : 120u),
		    1000000ULL * (1u + (rnd32() % 60u)), 8333333ULL, poff, false);
		assert(div >= 1u && div <= 4u);
	}
}

int main(void) {
	test_idle_ar_div();
	test_low_floor_and_dcs_tables();
	test_hbm_state_machine();
	printf("W65_DISPLAY_PARITY_ASAN_PASS\n");
	return 0;
}
"""

TSAN_HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

@W65_PURE@

static pthread_mutex_t ar_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t pnl_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t ar_base = 0x80000001u;
static uint32_t ar_mmio = 0x80000001u;
static uint32_t ar_div = 1u;
static uint32_t ar_paused = 0u;
static uint32_t als_lux = 0u;
static uint64_t als_ms = 0ULL;
static struct dpu_w65_hbm_state hbm_st;
static int stop_flag = 0;

static void *vsync_idle_thread(void *arg) {
	(void)arg;
	for (uint32_t i = 0; i < 15000u; i++) {
		uint64_t base = 8333333ULL;
		uint64_t per = (i % 3u == 0u) ? base : ((i % 3u == 1u) ? 16666666ULL : 33333333ULL);
		uint32_t tgt = dpu_w65_idle_ar_div(1u, 120u, per, base, false, false);
		if (__atomic_load_n(&ar_div, __ATOMIC_ACQUIRE) != tgt) {
			pthread_mutex_lock(&ar_lock);
			if (__atomic_load_n(&ar_paused, __ATOMIC_ACQUIRE) == 0u) {
				ar_mmio = (ar_base & ~0xffffu) | tgt;
				__atomic_store_n(&ar_div, tgt, __ATOMIC_RELEASE);
			}
			pthread_mutex_unlock(&ar_lock);
		}
	}
	return NULL;
}

static void *touch_present_thread(void *arg) {
	(void)arg;
	for (uint32_t i = 0; i < 15000u; i++) {
		if (__atomic_load_n(&ar_div, __ATOMIC_ACQUIRE) > 1u) {
			pthread_mutex_lock(&ar_lock);
			if (__atomic_load_n(&ar_paused, __ATOMIC_ACQUIRE) == 0u) {
				ar_mmio = ar_base;
				__atomic_store_n(&ar_div, 1u, __ATOMIC_RELEASE);
			}
			pthread_mutex_unlock(&ar_lock);
		}
		__atomic_store_n(&als_lux, (i % 4u == 0u) ? 40000000u : 5000000u, __ATOMIC_RELAXED);
		__atomic_store_n(&als_ms, (uint64_t)i * 500ULL, __ATOMIC_RELEASE);
	}
	return NULL;
}

static void *dcs_hbm_thread(void *arg) {
	(void)arg;
	for (uint32_t i = 0; i < 5000u; i++) {
		pthread_mutex_lock(&pnl_lock);
		/* Simulate DCS pause/resume + HBM eval concurrently with VSync/touch */
		pthread_mutex_lock(&ar_lock);
		__atomic_store_n(&ar_paused, 1u, __ATOMIC_RELEASE);
		ar_mmio &= ~0x80000000u;
		pthread_mutex_unlock(&ar_lock);

		uint32_t lx = __atomic_load_n(&als_lux, __ATOMIC_ACQUIRE);
		uint64_t ms = __atomic_load_n(&als_ms, __ATOMIC_ACQUIRE);
		uint32_t b = dpu_w65_hbm_eval(&hbm_st, 2u, lx, 3515u, 330, 450, false, ms);
		assert(b == 0u || (b >= 3516u && b <= NX789J_BL_HBM_MAX));

		pthread_mutex_lock(&ar_lock);
		ar_mmio = ar_base;
		__atomic_store_n(&ar_div, 1u, __ATOMIC_RELEASE);
		__atomic_store_n(&ar_paused, 0u, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&ar_lock);
		pthread_mutex_unlock(&pnl_lock);
	}
	__atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
	return NULL;
}

int main(void) {
	pthread_t t1, t2, t3;
	assert(pthread_create(&t1, NULL, vsync_idle_thread, NULL) == 0);
	assert(pthread_create(&t2, NULL, touch_present_thread, NULL) == 0);
	assert(pthread_create(&t3, NULL, dcs_hbm_thread, NULL) == 0);
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	pthread_join(t3, NULL);
	assert((ar_mmio & 0x80000000u) != 0u);
	assert((ar_mmio & 0xffffu) >= 1u && (ar_mmio & 0xffffu) <= 4u);
	printf("W65_DISPLAY_PARITY_TSAN_PASS\n");
	return 0;
}
"""


def run_compilers() -> None:
    dpu = DPU_C.read_text(encoding="utf-8")
    pure = between(
        dpu,
        "/* ---- Pure Wave-65 display parity helpers",
        "/* ---- End pure Wave-65 display parity helpers",
    )
    src = HARNESS.replace("@W65_PURE@", pure)
    tsan_src = TSAN_HARNESS.replace("@W65_PURE@", pure)

    compilers = [c for c in ("/usr/bin/clang", "/usr/bin/gcc", "clang", "gcc") if shutil.which(c)]
    seen = set()
    uniq_cc = []
    for c in compilers:
        rp = os.path.realpath(shutil.which(c) or c)
        if rp not in seen:
            seen.add(rp)
            uniq_cc.append(c)
    assert uniq_cc, "No host compiler found"

    with tempfile.TemporaryDirectory(prefix="w65_disp_") as td:
        for idx, cc in enumerate(uniq_cc):
            c_path = Path(td) / f"w65_{idx}.c"
            exe = Path(td) / f"w65_{idx}"
            c_path.write_text(src, encoding="utf-8", newline="\n")
            subprocess.run(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function", "-fsanitize=address,undefined",
                 "-fno-sanitize-recover=all", str(c_path), "-o", str(exe)],
                check=True,
            )
            r = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            assert "W65_DISPLAY_PARITY_ASAN_PASS" in r.stdout, r.stdout
        print(f"  [2/3] Dual-compiler ASan+UBSan + 20k fuzz ({', '.join(uniq_cc)}) PASS")

        clang = shutil.which("/usr/bin/clang") or shutil.which("clang")
        if clang:
            t_path = Path(td) / "w65_tsan.c"
            t_exe = Path(td) / "w65_tsan"
            t_path.write_text(tsan_src, encoding="utf-8", newline="\n")
            subprocess.run(
                [clang, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function", "-fsanitize=thread", "-pthread",
                 str(t_path), "-o", str(t_exe)],
                check=True,
            )
            r = subprocess.run([str(t_exe)], check=True, capture_output=True, text=True)
            assert "W65_DISPLAY_PARITY_TSAN_PASS" in r.stdout, r.stdout
            print("  [3/3] Clang TSan 3-thread AR-div/DCS/HBM concurrency stress PASS")


def main() -> int:
    print(f"=== Wave-65 NX789J Display Stock Parity Host Suite (repo={ROOT}) ===")
    test_static_invariants()
    run_compilers()
    print("=== ALL WAVE-65 DISPLAY PARITY HOST CHECKS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
