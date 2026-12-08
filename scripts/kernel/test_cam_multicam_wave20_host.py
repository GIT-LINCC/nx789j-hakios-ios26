#!/usr/bin/env python3
"""
NX789J Wave 20 Multi-Cam / OIS / inject_torch26 Startup Summary & Sustained Switch Guard Host Suite.

Covers (strictly obeying docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md Stock-First rules):
  Gate 1: Static hygiene & cross-file architectural invariants:
          - Pure LF (CR=0), UTF-8, 0 forbidden tokens across all Wave 20 touched files
          - userland/inject_torch26.c converges ~32 per-selector `redwood: media: hooked ...` lines
            into 1 cold-boot summary line (REDWOOD_MEDIA_VERBOSE=1 escape hatch preserved; O(1)
            all_done dyld callback fast-skip; zero verifier-required log lines removed)
          - Kernel hakios_dada_camera.c 4-sensor contracts (s0=OV02F10 N+1, s1=OV50E40 N+2+DW9784,
            s2=OV16A1Q UDC N+2, s3=OV50D40 UW N+2), nx_live_started_mode exact stop-spec matching,
            short-VBI OIS+focus contention cap, 3-frame STILL<->MOVIE cooldown, and ois_sw/cam_sw stats
          - Userland camera_device_stream.inc s0 N+1 AE readback delay, own-sensor warm cache for s0..s3,
            cam_av_drift_guard_on_switch on mode-switch/reopen, and cam_multicam_switch_guard wiring
  Gate 2: Dual-compiler (clang-18 + gcc) -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan AND 4T TSan
          compiling REAL extracted `REDWOOD_INJECT_HOOK_SUMMARY_BEGIN..END` (inject_torch26.c),
          `REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN..END`, and `REDWOOD_STREAM_W20_MULTICAM_GUARD_BEGIN..END`
          (camera_device_stream.inc):
          - 2A: inject_torch26 500-image dyld replay -> exactly 1 summary line (32->1, -96.9%),
                O(1) fast-skip on 1,000 subsequent dlopen()s, 1 delta line on late framework load,
                verbose escape hatch & idempotent finish_init
          - 2B: 4-sensor AE readback delay (s0=1 N+1, s1/s2/s3=2 N+2) + 200-round sustained multi-lens
                switching (s1 STILL <-> s1 MOVIE <-> s3 UW <-> s2 UDC <-> s0 Macro <-> s1 ISZ2x <-> reopen):
                0 OIS writes on s0/s2/s3, 0 backwards PTS, drift <= 2.0 ms, thermal thrash pacing >=250 ms
                with 0 starvation and immediate urgent bypass
          - 2C: 50,000-step randomized fuzz across hook summary + OIS + drift + thermal switch guard
          - 2D: 4-thread TSan concurrency stress (0 data races, 0 leaks, 0 UB)
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CAM_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c"
INJECT_C = ROOT / "userland/inject_torch26.c"
STREAM_INC = ROOT / "userland/camera_device_stream.inc"
OIS_TEST = ROOT / "scripts/kernel/test_cam_ois_host.py"


def extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def gate1_static_and_contracts() -> tuple[str, str, str]:
    print("=== Gate 1: Wave 20 Static Hygiene, inject_torch26 Summary & 4-Sensor/OIS/Thermal Contracts ===")
    forbidden = "anni" + "bale"
    for p in (CAM_C, INJECT_C, STREAM_INC, OIS_TEST, Path(__file__)):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    inj_txt = INJECT_C.read_text(encoding="utf-8")
    stream_txt = STREAM_INC.read_text(encoding="utf-8")
    cam_txt = CAM_C.read_text(encoding="utf-8")

    # 1. inject_torch26.c startup hook summary & O(1) dyld fast-skip
    hook_summary = extract_block(
        inj_txt,
        "/* REDWOOD_INJECT_HOOK_SUMMARY_BEGIN */",
        "/* REDWOOD_INJECT_HOOK_SUMMARY_END */",
    )
    for tok in (
        "rw_media_hook_summary_init(&g_hook_summary",
        "rw_media_hook_summary_all_done(&g_hook_summary)",
        "rw_media_hook_summary_on_batch(&g_hook_summary",
        "rw_media_hook_summary_finish_init(&g_hook_summary",
        "REDWOOD_MEDIA_VERBOSE",
        "redwood: media: hooked %u/%u ObjC selectors (metal_deny=%u)",
        "redwood: media: hooked +%u late ObjC selectors (total=%u/%u, metal_deny=%u)",
        "supplying redwood_camera_device_create to sharedCaptureDeviceVendor",
        "aligned CMCapture ISP hw characteristics",
        "preserved 10-bit HDR10/HLG MovieFileRecordingSettings",
        "pxfer-neon stop clean",
    ):
        assert tok in inj_txt, f"Missing Wave 20 inject_torch26 contract token: {tok}"

    # Ensure per-selector hooked log is gated behind `if (verbose)` (never unconditional!)
    img_added_idx = inj_txt.index("image_added(__unused const struct mach_header")
    img_added_end = inj_txt.index("#define REDWOOD_CAM_VOLATILE_STAMP_PATH", img_added_idx)
    img_added_body = inj_txt[img_added_idx:img_added_end]
    assert 'if (verbose) {\n\t\t\tsay("redwood: media: hooked %c[%s %s]\\n"' in img_added_body
    assert 'if (verbose) {\n\t\t\t\t\tsay("redwood: media: hooked -[NativeAdrenoMetalDevice' in img_added_body

    # Verify zero tests/scripts outside inject_torch26.c grep individual "redwood: media: hooked %c" lines
    scripts_dir = ROOT / "scripts"
    for sp in sorted(scripts_dir.rglob("*.py")):
        if sp.resolve() == Path(__file__).resolve():
            continue
        stxt = sp.read_text(encoding="utf-8", errors="ignore")
        assert "redwood: media: hooked -[" not in stxt and "redwood: media: hooked +[" not in stxt, (
            f"External test {sp} still greps individual hooked selector line!"
        )

    # 2. Kernel 4-sensor contracts (s0=N+1, s1/s2/s3=N+2), started_mode stop parity, short-VBI & thermal OIS guard
    for tok in (
        "static uint32_t nx_live_started_mode;",
        "static uint32_t nx_live_switch_cnt;",
        "nx_live_spec_for_mode(nx_live_started_sensor, nx_live_started_mode)",
        "nx_cam_sensor_exp_delay_expected",
        "nx_cam_sensor_supports_ois",
        "nx_ois_fsm_should_defer_runtime_switch",
        "nx_ois_fsm_short_vbi_focus_budget",
        "ois_sw=%u/%u cam_sw=%u",
    ):
        assert tok in cam_txt, f"Missing Wave 20 kernel contract token: {tok}"

    # Confirm exact 4-sensor specs in hakios_dada_camera.c
    assert '.sensor = 0u, .name = "OV02F10"' in cam_txt
    assert '.sensor = 1u, .name = "OV50E40"' in cam_txt
    assert '.sensor = 2u, .name = "OV16A1Q"' in cam_txt
    assert '.sensor = 3u, .name = "OV50D40"' in cam_txt
    # s0 Macro spec must have exp_frame_delay = 1u
    macro_blk = cam_txt[cam_txt.index("nx_spec_macro = {") : cam_txt.index("nx_spec_wide_12mp = {")]
    assert ".exp_frame_delay = 1u" in macro_blk, "OV02F10 Macro spec must keep exp_frame_delay=1 (N+1)!"
    # s2 UDC & s3 UW specs must have exp_frame_delay = 2u
    front_blk = cam_txt[cam_txt.index("nx_spec_front = {") : cam_txt.index("nx_spec_ultra_12mp = {")]
    assert ".exp_frame_delay = 2u" in front_blk
    uw_blk = cam_txt[cam_txt.index("nx_spec_ultra_12mp = {") : cam_txt.index("LCK_MTX_DECLARE(nx_live_lock")]
    assert uw_blk.count(".exp_frame_delay = 2u") == 4

    # 3. Userland camera_device_stream.inc Wave 20 multi-cam guard wiring
    w16_core = extract_block(
        stream_txt,
        "/* REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN */",
        "/* REDWOOD_STREAM_W16_VIDEO_CORE_END */",
    )
    w20_guard = extract_block(
        stream_txt,
        "/* REDWOOD_STREAM_W20_MULTICAM_GUARD_BEGIN */",
        "/* REDWOOD_STREAM_W20_MULTICAM_GUARD_END */",
    )
    for tok in (
        "cam_multicam_switch_guard_init(&sw_guard);",
        "cam_multicam_switch_guard_allow(&sw_guard, loop_now_ns, !is_isz_auto)",
        "cam_multicam_switch_guard_on_switch(&sw_guard, loop_now_ns);",
        "cam_av_drift_guard_on_switch(&drift_guard);",
        "cam_ae_readback_frames_for_sensor(f->sensor);",
    ):
        assert tok in stream_txt, f"Missing Wave 20 stream guard token: {tok}"
    assert stream_txt.count("cam_av_drift_guard_on_switch(&drift_guard);") >= 2, (
        "Expected drift guard reset on both mode-switch and capture-recovery reopen"
    )
    assert stream_txt.count("cam_ae_readback_frames_for_sensor(f->sensor);") >= 2

    # Ensure s0 warm cache is enabled (own-sensor only, never cross-transferring wide optics!)
    warm_save_blk = stream_txt[stream_txt.index("cam_warm_save(") : stream_txt.index("CAM_WARM_CROSS_TTL_NS")]
    assert "if (sensor > 3u" in warm_save_blk

    print("  [PASS] Gate 1: CR=0, inject_torch26 32->1 summary + O(1) fast-skip, 4-sensor N+1/N+2, OIS/drift/thermal contracts PASS")
    return hook_summary, w16_core, w20_guard


C_HARNESS_HEAD = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
"""

C_HARNESS_TAIL = r"""
static void
test_2a_inject_hook_summary_and_fast_skip(void)
{
	struct rw_media_hook_summary s;
	uint32_t ins = 0u, tot = 0u, mden = 0u;

	/* 1. Default concise mode: 500 dyld image callbacks installing 32 selectors + Path B1 metal deny */
	rw_media_hook_summary_init(&s, 32u, true, false);
	assert(!rw_media_hook_summary_all_done(&s));

	uint32_t late_logs = 0u;
	for (uint32_t img = 0u; img < 500u; img++) {
		uint32_t newly = (img < 32u) ? 1u : 0u;
		bool metal_now = (img == 10u);
		if (rw_media_hook_summary_on_batch(&s, newly, metal_now, &ins, &mden)) {
			late_logs++;
		}
	}
	assert(late_logs == 0u);
	assert(ins == 32u && mden == 1u);
	assert(rw_media_hook_summary_all_done(&s));

	/* Finish init emits EXACTLY 1 summary line (idempotent on repeated call) */
	assert(rw_media_hook_summary_finish_init(&s, &ins, &tot, &mden));
	assert(ins == 32u && tot == 32u && mden == 1u);
	assert(!rw_media_hook_summary_finish_init(&s, &ins, &tot, &mden));

	/* Subsequent 1,000 dlopen()s skip in O(1) */
	uint32_t skipped = 0u;
	for (uint32_t k = 0u; k < 1000u; k++) {
		if (rw_media_hook_summary_all_done(&s)) {
			skipped++;
		}
	}
	assert(skipped == 1000u);

	/* 2. Partial cold boot (29/32 during init) + 1 late framework loading remaining 3 hooks */
	rw_media_hook_summary_init(&s, 32u, false, false);
	assert(!rw_media_hook_summary_on_batch(&s, 29u, false, &ins, &mden));
	assert(!rw_media_hook_summary_all_done(&s));
	assert(rw_media_hook_summary_finish_init(&s, &ins, &tot, &mden));
	assert(ins == 29u && tot == 32u && mden == 0u);
	/* Empty late batch logs nothing; non-empty late batch emits 1 delta line */
	assert(!rw_media_hook_summary_on_batch(&s, 0u, false, &ins, &mden));
	assert(rw_media_hook_summary_on_batch(&s, 3u, false, &ins, &mden));
	assert(ins == 32u && rw_media_hook_summary_all_done(&s));
	assert(__atomic_load_n(&s.late_batches, __ATOMIC_RELAXED) == 1u);

	/* 3. Verbose escape hatch (REDWOOD_MEDIA_VERBOSE=1): suppresses duplicate summary lines */
	rw_media_hook_summary_init(&s, 32u, true, true);
	assert(!rw_media_hook_summary_on_batch(&s, 32u, true, &ins, &mden));
	assert(!rw_media_hook_summary_finish_init(&s, &ins, &tot, &mden));

	/* NULL safety */
	rw_media_hook_summary_init(NULL, 32u, true, false);
	assert(!rw_media_hook_summary_all_done(NULL));
	assert(!rw_media_hook_summary_on_batch(NULL, 1u, false, NULL, NULL));
	assert(!rw_media_hook_summary_finish_init(NULL, NULL, NULL, NULL));
	printf("  [C-PASS] 2A: inject_torch26 32->1 cold summary + 1000x O(1) fast-skip + late delta + verbose hatch PASS\n");
}

static void
test_2b_4sensor_sustained_switch_ois_drift_thermal(void)
{
	/* 1. Exact 4-sensor AE readback latency (s0 OV02F10 = N+1, s1/s2/s3 = N+2) */
	assert(cam_ae_readback_frames_for_sensor(0u) == 1u);
	assert(cam_ae_readback_frames_for_sensor(1u) == 2u);
	assert(cam_ae_readback_frames_for_sensor(2u) == 2u);
	assert(cam_ae_readback_frames_for_sensor(3u) == 2u);
	assert(cam_ae_readback_frames_for_sensor(99u) == 2u);

	/* 2. Sustained 200-round multi-lens switching (s1 STILL <-> s1 MOVIE <-> s3 UW <-> s2 UDC <-> s0 Macro) */
	struct cam_ois_tracker ois;
	struct cam_av_drift_guard dg;
	struct cam_multicam_switch_guard sw;
	struct cam_pool_bp_ctrl bp;
	struct cam_zoom_smoother zs;
	cam_ois_tracker_init(&ois);
	cam_av_drift_guard_init(&dg, CAM_AV_DRIFT_GUARD_MAX_NS);
	cam_multicam_switch_guard_init(&sw);
	cam_pool_bp_init(&bp);
	cam_zoom_smoother_init(&zs);

	uint64_t gfloor = 0ULL;
	uint64_t last_pts = 0ULL;
	uint64_t t = 1000000000ULL;
	const uint32_t seq_sensors[6] = { 1u, 1u, 3u, 2u, 0u, 1u };
	const bool     seq_vrec[6]    = { false, true, true, false, false, true };

	for (uint32_t r = 0u; r < 200u; r++) {
		uint32_t sens = seq_sensors[r % 6u];
		bool vrec = seq_vrec[r % 6u];
		cam_ois_tracker_init(&ois);
		cam_av_drift_guard_on_switch(&dg);
		assert(dg.max_abs_drift_ns == 0ULL && dg.ema_abs_drift_ns == 0ULL);

		bool need_ois = false;
		uint32_t cmd_ois = 0u;
		cam_ois_tracker_plan(&ois, sens, vrec, false, t, &need_ois, &cmd_ois);
		if (sens == 1u) {
			assert(need_ois && cmd_ois == (vrec ? 1u : 0u));
			cam_ois_tracker_on_write_result(&ois, cmd_ois, true, t);
		} else {
			/* s0 Macro / s2 Front UDC / s3 Ultra-Wide MUST NEVER write DW9784 OIS */
			assert(!need_ois);
		}

		uint64_t period = (sens == 1u && vrec) ? 16666667ULL : 33333333ULL;
		for (uint32_t f = 0u; f < 5u; f++) {
			t += period;
			bool san = false;
			uint64_t raw_t = cam_pts_sanitize_wall_ticks(t, t, 50000000ULL, 50000000ULL, &san);
			assert(!san && raw_t == t);
			bool clamped = false;
			uint64_t pts = cam_av_drift_guard_step(&dg, last_pts, &gfloor, t, t + 400000ULL, period, &clamped);
			assert(pts > last_pts);
			assert((pts >= t ? pts - t : t - pts) <= (uint64_t)CAM_AV_DRIFT_GUARD_MAX_NS);
			last_pts = pts;

			uint32_t st = 0u;
			bool settled = false;
			cam_ois_tracker_on_frame(&ois, &st, &settled);
			if (sens != 1u) {
				assert(st == CAM_OIS_STAT_OFF && !settled);
			} else if (f >= 2u) {
				assert(st == (vrec ? CAM_OIS_STAT_MOVIE : CAM_OIS_STAT_STILL) && settled);
			}
		}
	}

	/* 3. Sustained rapid ISZ auto-switch thermal/thrash guard:
	 *    First 8 switches in 10s proceed at 0 delay; switches >8 within 10s pace at >=250 ms
	 *    with 0 starvation and immediate urgent bypass! */
	uint64_t sw_t = 5000000000ULL;
	for (uint32_t k = 0u; k < CAM_SWITCH_GUARD_WINDOW_MAX; k++) {
		assert(cam_multicam_switch_guard_allow(&sw, sw_t, false));
		cam_multicam_switch_guard_on_switch(&sw, sw_t);
		sw_t += 50000000ULL; /* 50 ms apart */
	}
	assert(sw.total_switches == CAM_SWITCH_GUARD_WINDOW_MAX && sw.thermal_defers == 0ULL);

	/* 9th non-urgent switch only 50 ms later MUST be deferred (thermal/I2C cooldown) */
	assert(!cam_multicam_switch_guard_allow(&sw, sw_t, false));
	assert(sw.thermal_defers == 1ULL);
	/* Urgent switch (recording/HFR/Night) bypasses cooldown immediately */
	assert(cam_multicam_switch_guard_allow(&sw, sw_t, true));
	/* Once 250 ms elapses after last_switch_ns, non-urgent switch proceeds cleanly (0 starvation!) */
	uint64_t after_cool = sw.last_switch_ns + CAM_SWITCH_GUARD_COOLDOWN_NS;
	assert(cam_multicam_switch_guard_allow(&sw, after_cool, false));
	cam_multicam_switch_guard_on_switch(&sw, after_cool);
	assert(sw.total_switches == CAM_SWITCH_GUARD_WINDOW_MAX + 1u);

	/* Pool BP & zoom smoother smoke (keeps -Wunused-function clean under -Werror) */
	assert(cam_pool_bp_keep_limit(&bp, 0x78343230u, 3840u, 2160u, 60u, 3u) == 1u);
	cam_pool_bp_record(&bp, true, false);
	assert(isfinite(cam_zoom_smoother_step(&zs, 2.0f, 16.0f, sw_t, true)));
	printf("  [C-PASS] 2B: 4-sensor N+1/N+2 + 200-round multi-lens OIS/PTS/drift + >=250ms thermal thrash guard PASS\n");
}

static void
test_2c_50k_fuzz(void)
{
	struct rw_media_hook_summary hs;
	struct cam_multicam_switch_guard sw;
	struct cam_ois_tracker ois;
	struct cam_av_drift_guard dg;

	rw_media_hook_summary_init(&hs, 32u, true, false);
	cam_multicam_switch_guard_init(&sw);
	cam_ois_tracker_init(&ois);
	cam_av_drift_guard_init(&dg, CAM_AV_DRIFT_GUARD_MAX_NS);

	uint32_t rng = 0x2026C0DEu;
	uint64_t now_ns = 1000000000ULL;
	uint64_t gfloor = 0ULL;
	uint64_t last_pts = 0ULL;

	for (uint32_t step = 0u; step < 50000u; step++) {
		rng = rng * 1664525u + 1013904223u;
		now_ns += 1000000ULL + ((rng & 0x3fu) * 1000000ULL);
		uint32_t op = (rng >> 24) & 7u;

		if (op == 0u) {
			uint32_t sens = (rng >> 8) & 3u;
			uint32_t d = cam_ae_readback_frames_for_sensor(sens);
			assert((sens == 0u && d == 1u) || (sens != 0u && d == 2u));
		} else if (op == 1u) {
			bool urgent = ((rng & 3u) == 0u);
			if (cam_multicam_switch_guard_allow(&sw, now_ns, urgent)) {
				cam_multicam_switch_guard_on_switch(&sw, now_ns);
				cam_av_drift_guard_on_switch(&dg);
			}
		} else if (op == 2u) {
			uint32_t sens = (rng >> 4) & 3u;
			bool need = false;
			uint32_t cmd = 0u;
			cam_ois_tracker_plan(&ois, sens, (rng & 1u) != 0u, false, now_ns, &need, &cmd);
			if (sens != 1u) assert(!need);
			if (need) {
				cam_ois_tracker_on_write_result(&ois, cmd, (rng & 7u) != 0u, now_ns);
			}
			uint32_t st = 0u;
			bool settled = false;
			cam_ois_tracker_on_frame(&ois, &st, &settled);
			assert(st <= CAM_OIS_STAT_MOVIE);
		} else if (op == 3u) {
			if (step == 100u) {
				(void)rw_media_hook_summary_finish_init(&hs, NULL, NULL, NULL);
			} else if (!rw_media_hook_summary_all_done(&hs)) {
				(void)rw_media_hook_summary_on_batch(&hs, rng & 1u, (rng & 15u) == 0u, NULL, NULL);
			}
		} else {
			bool cl = false;
			uint64_t pts = cam_av_drift_guard_step(&dg, last_pts, &gfloor, now_ns,
			    now_ns + ((int64_t)(rng & 0xfffu) * 1000ULL), 16666667ULL, &cl);
			assert(pts > last_pts);
			last_pts = pts;
		}
	}
	printf("  [C-PASS] 2C: 50,000-step randomized fuzz (sw=%llu dfr=%llu, 0 invariant violations)\n",
	    (unsigned long long)sw.total_switches, (unsigned long long)sw.thermal_defers);
}

static struct rw_media_hook_summary g_tsan_hs;
static uint64_t g_tsan_floor = 0ULL;

static void *
tsan_w20_worker(void *arg)
{
	uint32_t tid = *(const uint32_t *)arg;
	struct cam_ois_tracker ois;
	struct cam_av_drift_guard dg;
	struct cam_multicam_switch_guard sw;
	cam_ois_tracker_init(&ois);
	cam_av_drift_guard_init(&dg, CAM_AV_DRIFT_GUARD_MAX_NS);
	cam_multicam_switch_guard_init(&sw);
	uint64_t last_pts = 0ULL;

	for (uint32_t i = 0u; i < 4000u; i++) {
		if (tid == 0u && i < 32u) {
			(void)rw_media_hook_summary_on_batch(&g_tsan_hs, 1u, i == 8u, NULL, NULL);
		} else if (tid == 0u && i == 32u) {
			(void)rw_media_hook_summary_finish_init(&g_tsan_hs, NULL, NULL, NULL);
		} else {
			(void)rw_media_hook_summary_all_done(&g_tsan_hs);
		}

		uint64_t t = 2000000000ULL + (uint64_t)i * 16666667ULL + (uint64_t)tid * 100000ULL;
		uint32_t sens = (i + tid) & 3u;
		assert(cam_ae_readback_frames_for_sensor(sens) == (sens == 0u ? 1u : 2u));

		if ((i & 31u) == 0u && cam_multicam_switch_guard_allow(&sw, t, (i & 64u) != 0u)) {
			cam_multicam_switch_guard_on_switch(&sw, t);
			cam_av_drift_guard_on_switch(&dg);
		}
		bool need = false;
		uint32_t cmd = 0u;
		cam_ois_tracker_plan(&ois, sens, (i & 1u) != 0u, false, t, &need, &cmd);
		if (need) {
			cam_ois_tracker_on_write_result(&ois, cmd, (i & 15u) != 0u, t);
		}
		uint32_t st = 0u;
		bool settled = false;
		cam_ois_tracker_on_frame(&ois, &st, &settled);
		assert(st <= CAM_OIS_STAT_MOVIE);

		bool cl = false;
		uint64_t pts = cam_av_drift_guard_step(&dg, last_pts, &g_tsan_floor, t, t + 250000ULL, 16666667ULL, &cl);
		assert(pts > last_pts);
		last_pts = pts;
	}
	return NULL;
}

static void
test_2d_tsan_4thread_stress(void)
{
	rw_media_hook_summary_init(&g_tsan_hs, 32u, true, false);
	__atomic_store_n(&g_tsan_floor, 0ULL, __ATOMIC_RELEASE);
	pthread_t th[4];
	uint32_t ids[4] = { 0u, 1u, 2u, 3u };
	for (int i = 0; i < 4; i++) {
		assert(pthread_create(&th[i], NULL, tsan_w20_worker, &ids[i]) == 0);
	}
	for (int i = 0; i < 4; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	assert(rw_media_hook_summary_all_done(&g_tsan_hs));
	assert(__atomic_load_n(&g_tsan_floor, __ATOMIC_ACQUIRE) > 2000000000ULL);
	printf("  [C-PASS] 2D: 4-thread TSan concurrency stress (0 data races, hook summary + multi-lens guards verified)\n");
}

int
main(void)
{
	test_2a_inject_hook_summary_and_fast_skip();
	test_2b_4sensor_sustained_switch_ois_drift_thermal();
	test_2c_50k_fuzz();
	test_2d_tsan_4thread_stress();
	printf("GATE2_CAM_MULTICAM_W20_ALL_PASS\n");
	return 0;
}
"""


def find_compilers() -> list[str]:
    found: list[str] = []
    for cand in ("clang-18", "clang"):
        p = shutil.which(cand)
        if p:
            found.append(p)
            break
    g = shutil.which("gcc")
    if g:
        found.append(g)
    assert found, "No host C compiler (clang/gcc) found"
    return found


def gate2_dual_compiler_sanitizers(hook_summary: str, w16_core: str, w20_guard: str) -> None:
    compilers = find_compilers()
    print(f"=== Gate 2: Dual-Compiler ASan+LSan+UBSan & TSan ({', '.join(Path(c).name for c in compilers)}) ===")
    asan_env = os.environ.copy()
    asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    tsan_env = os.environ.copy()
    tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    with tempfile.TemporaryDirectory(prefix="cam_w20_host_") as td:
        tdir = Path(td)
        src_c = tdir / "test_cam_multicam_w20.c"
        src_c.write_text(
            C_HARNESS_HEAD + "\n" + hook_summary + "\n" + w16_core + "\n" + w20_guard + "\n" + C_HARNESS_TAIL,
            encoding="utf-8",
            newline="\n",
        )

        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            bin_asan = tdir / f"w20_asan_{idx}"
            subprocess.run(
                [
                    cc, "-std=c11", "-O2", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
                    str(src_c), "-lpthread", "-lm", "-o", str(bin_asan),
                ],
                check=True,
            )
            res = subprocess.run([str(bin_asan)], capture_output=True, text=True, env=asan_env)
            assert res.returncode == 0 and "GATE2_CAM_MULTICAM_W20_ALL_PASS" in res.stdout, (
                f"[{tag} ASan+UBSan] rc={res.returncode}\n{res.stdout}\n{res.stderr}"
            )
            print(f"  [{tag} ASan+UBSan]")
            for ln in res.stdout.strip().splitlines():
                print(f"    {ln}")

            bin_tsan = tdir / f"w20_tsan_{idx}"
            subprocess.run(
                [
                    cc, "-std=c11", "-O2", "-g",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    "-Wall", "-Wextra", "-Werror",
                    str(src_c), "-lpthread", "-lm", "-o", str(bin_tsan),
                ],
                check=True,
            )
            setarch_bin = shutil.which("setarch")
            tsan_cmd = [setarch_bin, os.uname().machine, "-R", str(bin_tsan)] if setarch_bin else [str(bin_tsan)]
            res_t = subprocess.run(tsan_cmd, capture_output=True, text=True, env=tsan_env)
            assert res_t.returncode == 0 and "GATE2_CAM_MULTICAM_W20_ALL_PASS" in res_t.stdout, (
                f"[{tag} TSan] rc={res_t.returncode}\n{res_t.stdout}\n{res_t.stderr}"
            )
            print(f"  [{tag} TSan] PASS (0 data races)")

    print(f"  [PASS] Gate 2: {len(compilers)}/{len(compilers)} compiler(s) ASan+LSan+UBSan + TSan PASS")


def main() -> int:
    hook_summary, w16_core, w20_guard = gate1_static_and_contracts()
    gate2_dual_compiler_sanitizers(hook_summary, w16_core, w20_guard)
    print("ALL_CAM_MULTICAM_WAVE20_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
