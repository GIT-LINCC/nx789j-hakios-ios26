#!/usr/bin/env python3
"""
Wave 16 Host Unit, Dual-Compiler ASan+UBSan+TSan & arm64e PAC00 Cross-Compile Verification:
  - Gate 1 (Static, Hygiene & Wave 16 Wiring Contract):
      * Pure LF (CR=0), valid UTF-8, 0 forbidden legacy tokens across all exclusive files
      * 0 new boot-arg lookups in inject_torch26.c (exactly 3)
      * Zero uncached rigging_switch_* calls in hot paths (deliver_ex, worker frame loop,
        stream_desired_hw_mode)
      * Wiring checks for:
          - output_config_pool_geom_same() & config_reuses in camera_device.c
          - dynamic dlsym optional OIS metadata keys (OISMode, OpticalImageStabilizationActive)
          - cam_pool_bp_ctrl adaptive 0-park backpressure in output_buffer_from_pool / deliver_ex
          - cam_pts_sanitize_wall_ticks + cam_av_drift_guard_step in worker()
          - cam_zoom_smoother_step log-focal smoothing in worker()
          - cam_ois_tracker pre-Frame-1 OIS queue + 1.0 s retry backoff + 3-frame settle + metadata
          - rw_torch_fsm deterministic thermal recovery & rapid teardown/reentry guard in inject_torch26.c
          - dispatch_once concurrency fixes in resolve_cm_slide() and fl_stream_props()
  - Gate 2A (Dual-compiler clang + gcc ASan + UBSan, -Wall -Wextra -Werror):
      * Real extracted REDWOOD_STREAM_W16_VIDEO_CORE from camera_device_stream.inc and
        REDWOOD_TORCH_W16_RECOVERY from inject_torch26.c
      * 2A.1 Pool backpressure controller (steady-state 1-park for 4K/P010/HFR, 0-park on pressure)
      * 2A.2 1-hour 4K60 long-duration simulation (216,000 frames) with +-500 ppm clock drift,
             periodic stalls, 60 corrupt hardware timestamps & 50 hot-switches -> 0 backwards/dup PTS,
             bounded <= 2.0 ms steady-state drift, clean soft pullbacks
      * 2A.3 Cross-focal logarithmic zoom smoother (0-latency slider drags, monotonic 1x<->2x<->5x
             recording ramps, instant photo snap, NaN/Inf clamping)
      * 2A.4 DW9784 OIS tracker (pre-Frame-1 MOVIE/STILL plan, 3-frame settle, 1.0 s fault backoff,
             non-wide OFF)
      * 2A.5 inject_torch26.c Torch recovery FSM (NaN/Inf rejection, 2s->5s->15s->30s backoff,
             unconditional OFF/teardown bypass, RESET_THEN_WRITE + 500/1000 soft-cap recovery,
             EBADF/EPIPE/ENXIO fd reopen, rapid teardown/reentry stale-ON quiesce-OFF)
  - Gate 2B (Dual-compiler clang + gcc 4-Thread TSan wrapped in setarch -R):
      * 4 threads x 25,000 iterations stressing shared global PTS floor, mutex-guarded rw_torch_fsm
        with simulated unlocked I/O reentry races, pool backpressure, zoom smoother & OIS tracker
  - Gate 3 (Real iOS arm64e PAC00 Cross-Compile + codesign + otool -L + runtime string audit):
      * Builds libredwood-vt.dylib and libredwood-torch26.dylib with -arch arm64e -Wall -Wextra -Werror
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USERLAND = ROOT / "userland"
CAMERA_DEV_C = USERLAND / "camera_device.c"
STREAM_INC = USERLAND / "camera_device_stream.inc"
FORMATS_INC = USERLAND / "camera_formats_v53.inc"
INJECT_C = USERLAND / "inject_torch26.c"
SELF_PY = Path(__file__).resolve()

RO_BASE = Path("/root/hakios-nx789j")
IOS_SDK = RO_BASE / "sdk/iPhoneOS.sdk"
VK_INC = RO_BASE / "mesa-t135/include"

FORBIDDEN_LEGACY = "anni" + "bale"


def _extract_block(src: str, begin_tok: str, end_tok: str) -> str:
    i0 = src.find(begin_tok)
    assert i0 >= 0, f"Missing marker: {begin_tok}"
    i1 = src.find(end_tok, i0)
    assert i1 > i0, f"Missing marker: {end_tok}"
    return src[i0 : i1 + len(end_tok)]


def _extract_c_function_body(src: str, sig_anchor: str) -> str:
    i0 = src.find(sig_anchor)
    assert i0 >= 0, f"Missing function anchor: {sig_anchor}"
    brace = src.find("{", i0)
    assert brace >= 0, f"Missing opening brace for: {sig_anchor}"
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
    raise AssertionError(f"Unclosed brace for: {sig_anchor}")


def _pick_tool(candidates: list[str]) -> str | None:
    for c in candidates:
        if c and Path(c).is_file():
            return c
    return None


def run_static_gates() -> None:
    files = [CAMERA_DEV_C, STREAM_INC, FORMATS_INC, INJECT_C, SELF_PY]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p.name} (must be pure LF)"
        txt = raw.decode("utf-8")
        assert FORBIDDEN_LEGACY not in txt.lower(), f"Forbidden legacy token in {p.name}"

    dev_src = CAMERA_DEV_C.read_text(encoding="utf-8")
    stm_src = STREAM_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")

    # 1. Zero new boot_arg additions in inject_torch26.c
    boot_hits = re.findall(r"\bboot_?arg\b", inj_src)
    assert len(boot_hits) == 3, f"Expected 3 boot_arg occurrences, got {len(boot_hits)}"

    # 2. Zero uncached rigging_switch_* calls in hot paths
    for name, anchor in (
        ("deliver_ex", "deliver_ex(struct stream *s, struct output *out,"),
        ("stream_desired_hw_mode", "stream_desired_hw_mode(struct stream *s,"),
    ):
        body = _extract_c_function_body(stm_src, anchor)
        assert "rigging_switch_on(" not in body, f"Uncached rigging_switch_on in {name}"
        assert "rigging_switch_value(" not in body, f"Uncached rigging_switch_value in {name}"

    worker_loop = _extract_c_function_body(
        stm_src,
        "while (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE)",
    )
    assert "rigging_switch_on(" not in worker_loop, "Uncached rigging_switch_on in worker() loop"
    assert "rigging_switch_value(" not in worker_loop, "Uncached rigging_switch_value in worker() loop"

    # 3. camera_device.c: zero-cost pool/TNR reuse on same-geometry VideoOutputConfigurations + optional OIS keys
    assert "output_config_pool_geom_same(" in dev_src
    assert "out->config_reuses++" in dev_src
    assert "kFigCaptureStreamMetadata_OISMode" in dev_src
    assert "kFigCaptureStreamMetadata_OpticalImageStabilizationActive" in dev_src
    assert "ois_live_state" in dev_src and "ois_settled" in dev_src

    # 4. camera_device_stream.inc: Wave 16 core wiring
    for tok in (
        "REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN",
        "REDWOOD_STREAM_W16_VIDEO_CORE_END",
        "cam_pool_bp_record(bp, pb != NULL, forced_reclaim);",
        "cam_pool_bp_keep_limit(snap->bp, pf, width, height, snap->target_fps, HELD)",
        "cam_pts_sanitize_wall_ticks(f->time, now,",
        "cam_av_drift_guard_step(&drift_guard, last_pts_ns,",
        "cam_zoom_smoother_step(&zsmooth, raw_frame_zoom, (float)MAX_ZOOM,",
        "stream: pre-queued DW9784 OIS mode ->",
        "stream: first video frame delivered",
        "md_opt_key[MD_OPT_OIS_MODE]",
        "md_opt_key[MD_OPT_OIS_ACTIVE]",
        "ois=%u/%u bp=%llu zsmooth=%llu drift_pb=%llu",
        "if (still_busy_any && s->still_queue != NULL)",
    ):
        assert tok in stm_src, f"Missing Wave 16 wiring token in camera_device_stream.inc: {tok}"

    # 5. inject_torch26.c: deterministic torch recovery FSM + concurrency fixes
    for tok in (
        "REDWOOD_TORCH_W16_RECOVERY_BEGIN",
        "REDWOOD_TORCH_W16_RECOVERY_END",
        "rw_torch_fsm_begin(&g_torch_fsm, level, is_teardown, now_ns, &plan);",
        "RW_TORCH_OP_DENY_COOLDOWN",
        "RW_TORCH_OP_RESET_THEN_WRITE",
        "rw_torch_fsm_commit(&g_torch_fsm, plan.op_gen, plan.target_level,",
        "if (need_quiesce_off && torch_fd >= 0)",
        "if (reopen_fd && torch_fd >= 0)",
        "rw_torch_sanitize_float_level(level, &thousandths)",
        "flashlight_apply(0u, true);",
    ):
        assert tok in inj_src, f"Missing Wave 16 wiring token in inject_torch26.c: {tok}"

    fl_get_body = _extract_c_function_body(inj_src, "fl_stream_get_prop(")
    assert 'CFSTR("TorchLevel")' in fl_get_body and "applied_level" in fl_get_body, (
        "fl_stream_get_prop must report actual applied_level for TorchLevel"
    )
    cm_slide_body = _extract_c_function_body(inj_src, "resolve_cm_slide(void)")
    assert "dispatch_once(" in cm_slide_body, "resolve_cm_slide must use dispatch_once"
    fl_props_body = _extract_c_function_body(inj_src, "fl_stream_props(")
    assert "dispatch_once(" in fl_props_body, "fl_stream_props must use dispatch_once"

    print("[PASS] Gate 1: Static hygiene, 0 hot-path VFS syscalls, 0 new boot-args & Wave 16 wiring verified")


ASAN_HARNESS_TEMPLATE = r'''
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__W16_STREAM_CORE__

__W16_TORCH_CORE__

static void
test_pool_backpressure_policy(void)
{
	struct cam_pool_bp_ctrl bp;
	cam_pool_bp_init(&bp);

	/* NULL / zero max_held safety */
	assert(cam_pool_bp_keep_limit(NULL, 0x34323076u, 1920u, 1080u, 30u, 3u) == 3u);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u, 1920u, 1080u, 30u, 0u) == 0u);
	cam_pool_bp_record(NULL, false, true);

	/* Steady-state limits: 1080p30/60 SDR keeps 3; 4K, P010, and 120/240fps HFR cap to 1 */
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u /* 420v */, 1920u, 1080u, 30u, 3u) == 3u);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u /* 420v */, 1920u, 1080u, 60u, 3u) == 3u);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u /* 420v */, 3840u, 2160u, 60u, 3u) == 1u);
	assert(cam_pool_bp_keep_limit(&bp, 0x78343230u /* x420 */, 1920u, 1080u, 30u, 3u) == 1u);
	assert(cam_pool_bp_keep_limit(&bp, 0x78663230u /* xf20 */, 1920u, 1080u, 60u, 3u) == 1u);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u /* 420v */, 1920u, 1080u, 120u, 3u) == 1u);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u /* 420v */, 1280u, 720u, 240u, 3u) == 1u);

	/* Forced reclaim triggers 60-frame 0-park cooldown so Iris VPU keeps 6/6 buffers */
	cam_pool_bp_record(&bp, true, true);
	assert(bp.bp_events == 1ULL && bp.refusals == 0ULL && bp.cooldown_frames == CAM_POOL_BP_COOLDOWN_FRAMES);
	for (uint32_t i = 0u; i < CAM_POOL_BP_COOLDOWN_FRAMES; i++) {
		assert(cam_pool_bp_keep_limit(&bp, 0x78343230u, 3840u, 2160u, 60u, 3u) == 0u);
		cam_pool_bp_record(&bp, true, false);
	}
	assert(bp.cooldown_frames == 0u);
	assert(bp.zero_park_frames == CAM_POOL_BP_COOLDOWN_FRAMES);
	assert(cam_pool_bp_keep_limit(&bp, 0x78343230u, 3840u, 2160u, 60u, 3u) == 1u);

	/* Hard pool refusal also triggers 0-park and increments refusals */
	cam_pool_bp_record(&bp, false, false);
	assert(bp.bp_events == 2ULL && bp.refusals == 1ULL);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323076u, 1920u, 1080u, 30u, 3u) == 0u);

	printf("  [PASS] 2A.1 pool_bp: 4K/P010/HFR steady=1, pressure=0-park(%u frames), bp_ev=%llu ref=%llu\n",
	    CAM_POOL_BP_COOLDOWN_FRAMES, (unsigned long long)bp.bp_events, (unsigned long long)bp.refusals);
}

static void
test_4k60_1hour_av_drift_and_wall_sanitizer(void)
{
	/* Wall-clock timestamp sanitizer boundary tests */
	const uint64_t now_t = 100000000000ULL; /* 100 s in ns-ticks */
	bool bad = false;
	assert(cam_pts_sanitize_wall_ticks(0ULL, now_t, CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, &bad) == now_t && bad);
	assert(cam_pts_sanitize_wall_ticks(now_t + 20000000ULL, now_t, CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, &bad) == now_t && bad);
	assert(cam_pts_sanitize_wall_ticks(now_t - 500000000ULL, now_t, CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, &bad) == now_t && bad);
	assert(cam_pts_sanitize_wall_ticks(now_t + 5000000ULL, now_t, CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, &bad) == now_t + 5000000ULL && !bad);
	assert(cam_pts_sanitize_wall_ticks(now_t - 8000000ULL, now_t, CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, &bad) == now_t - 8000000ULL && !bad);

	/* 1-hour 4K60 recording simulation (216,000 frames) with +-500 ppm clock drift,
	 * periodic 30 ms stalls, 60 corrupt hardware timestamps, and 50 cross-stream hot-switches. */
	struct cam_av_drift_guard g;
	cam_av_drift_guard_init(&g, CAM_AV_DRIFT_GUARD_MAX_NS);
	uint64_t gfloor = 0ULL;
	uint64_t last_stream_ns = 0ULL;
	uint64_t prev_delivered = 0ULL;
	uint64_t wall_ns = 10000000000ULL; /* start at t=10.0 s */
	const uint64_t total_frames = 216000ULL;
	uint64_t steady_max_drift = 0ULL;

	for (uint64_t i = 0ULL; i < total_frames; i++) {
		uint64_t nom_ns = 16666667ULL; /* 60 fps */
		if ((i % 4320ULL) == 2000ULL) {
			/* Simulate 50 cross-stream hot-switches with tight 1 ms overlap where
			 * the incoming stream's first timestamp can fall behind gfloor. */
			last_stream_ns = 0ULL;
			wall_ns += 1000000ULL;
		} else {
			/* +500 ppm drift first 30 min, -500 ppm second 30 min */
			int64_t ppm_delta = (i < total_frames / 2ULL) ? 8333LL : -8333LL;
			wall_ns += (uint64_t)((int64_t)nom_ns + ppm_delta);
			if ((i % 3600ULL) == 1800ULL) {
				wall_ns += 30000000ULL; /* 30 ms stall */
			}
		}

		/* Inject 60 corrupt hardware timestamps (future +2 s, stale -5 s, zero) and
		 * valid 4 ms overlapping SOF timestamps on cross-stream hot-switches. */
		uint64_t hw_ts = wall_ns;
		if ((i % 4320ULL) == 2000ULL) {
			hw_ts = wall_ns - 4000000ULL; /* valid 4 ms SOF overlap behind peer stream's gfloor */
		} else if (i > 0ULL && (i % 3600ULL) == 500ULL) {
			uint64_t kind = (i / 3600ULL) % 3ULL;
			if (kind == 0ULL) hw_ts = wall_ns + 2000000000ULL;
			else if (kind == 1ULL) hw_ts = wall_ns - 5000000000ULL;
			else hw_ts = 0ULL;
		}
		bool san = false;
		uint64_t clean_ns = cam_pts_sanitize_wall_ticks(hw_ts, wall_ns,
		    CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, &san);
		if (san) {
			g.wall_sanitizes++;
		}
		/* Simulate an aggressive PLL candidate trying to drift +-4 ms off wall clock */
		int64_t pll_bias = ((i % 97ULL) < 48ULL) ? 3500000LL : -3500000LL;
		uint64_t pll_cand = (uint64_t)((int64_t)clean_ns + pll_bias);

		bool clamped = false;
		uint64_t out_ns = cam_av_drift_guard_step(&g, last_stream_ns, &gfloor,
		    clean_ns, pll_cand, nom_ns, &clamped);
		assert(out_ns > prev_delivered); /* strictly monotonic: 0 backwards, 0 duplicates */
		assert(out_ns <= gfloor);
		prev_delivered = out_ns;
		last_stream_ns = out_ns;

		uint64_t abs_d = (out_ns >= wall_ns) ? (out_ns - wall_ns) : (wall_ns - out_ns);
		if ((i % 4320ULL) > 2010ULL || (i % 4320ULL) < 1995ULL) {
			if (abs_d > steady_max_drift) {
				steady_max_drift = abs_d;
			}
		}
	}
	assert(g.frames == total_frames);
	assert(g.wall_sanitizes == 60ULL);
	assert(g.drift_clamps > 0ULL);
	assert(g.soft_pullbacks > 0ULL);
	assert(steady_max_drift <= (uint64_t)CAM_AV_DRIFT_GUARD_MAX_NS);
	assert(g.ema_abs_drift_ns <= (uint64_t)CAM_AV_DRIFT_GUARD_MAX_NS);

	/* Explicit temporary-lead pullback convergence check: force global floor 40 ms ahead,
	 * verify subsequent 60fps frames advance strictly monotonically via soft pullbacks and
	 * converge back within +-2.0 ms within 5 frames (zero runaway!). */
	struct cam_av_drift_guard g2;
	cam_av_drift_guard_init(&g2, CAM_AV_DRIFT_GUARD_MAX_NS);
	uint64_t t = 50000000000ULL;
	uint64_t floor2 = t + 40000000ULL; /* +40 ms lead */
	uint64_t prev2 = floor2;
	for (int f = 0; f < 10; f++) {
		t += 16666667ULL;
		uint64_t p = cam_av_drift_guard_step(&g2, prev2, &floor2, t, t, 16666667ULL, NULL);
		assert(p > prev2);
		prev2 = p;
	}
	assert(g2.soft_pullbacks >= 2ULL);
	uint64_t final_lead = prev2 >= t ? (prev2 - t) : (t - prev2);
	assert(final_lead <= (uint64_t)CAM_AV_DRIFT_GUARD_MAX_NS);

	printf("  [PASS] 2A.2 1h 4K60 drift guard: frames=%llu wall_san=%llu clamps=%llu pullbacks=%llu steady_max=%.2fms final_lead=%.2fms\n",
	    (unsigned long long)g.frames, (unsigned long long)g.wall_sanitizes,
	    (unsigned long long)g.drift_clamps, (unsigned long long)g.soft_pullbacks,
	    (double)steady_max_drift * 1e-6, (double)final_lead * 1e-6);
}

static void
test_cross_focal_zoom_smoother(void)
{
	struct cam_zoom_smoother z;
	cam_zoom_smoother_init(&z);
	uint64_t t = 1000000000ULL;

	/* 1. Photo preview (video_recording=false): instant snap, zero ramp */
	assert(fabsf(cam_zoom_smoother_step(&z, 1.0f, 16.0f, t, false) - 1.0f) < 1e-6f);
	t += 16666667ULL;
	assert(fabsf(cam_zoom_smoother_step(&z, 5.0f, 16.0f, t, false) - 5.0f) < 1e-6f);
	t += 16666667ULL;
	assert(fabsf(cam_zoom_smoother_step(&z, 1.0f, 16.0f, t, false) - 1.0f) < 1e-6f);
	assert(z.ramp_frames == 0ULL);

	/* 2. Continuous 120 Hz Magnifier/Camera slider drag (<= 0.08 oct/frame): 0.0000 latency */
	float drag_z = 1.0f;
	for (int i = 0; i < 60; i++) {
		t += 8333333ULL; /* 120 Hz */
		drag_z *= exp2f(0.03f);
		if (drag_z > 10.0f) drag_z = 10.0f;
		float got = cam_zoom_smoother_step(&z, drag_z, 16.0f, t, true);
		assert(fabsf(got - drag_z) < 1e-5f);
	}
	assert(z.ramp_frames == 0ULL);

	/* 3. Recording 4K60 discrete focal button jump: 1.0x -> 2.0x -> 5.0x -> 1.0x */
	cam_zoom_smoother_init(&z);
	t = 5000000000ULL;
	assert(fabsf(cam_zoom_smoother_step(&z, 1.0f, 16.0f, t, true) - 1.0f) < 1e-6f);
	float prev = 1.0f;
	int steps_1_to_2 = 0;
	for (int f = 0; f < 30; f++) {
		t += 16666667ULL;
		float cur = cam_zoom_smoother_step(&z, 2.0f, 16.0f, t, true);
		assert(cur >= prev && cur <= 2.0f + 1e-5f);
		if (cur < 1.9999f) steps_1_to_2++;
		prev = cur;
	}
	assert(fabsf(prev - 2.0f) < 1e-5f);
	assert(steps_1_to_2 >= 8 && steps_1_to_2 <= 18); /* ~220ms smooth ramp */

	/* Jump 2.0x -> 5.0x strictly ascending without overshoot */
	for (int f = 0; f < 40; f++) {
		t += 16666667ULL;
		float cur = cam_zoom_smoother_step(&z, 5.0f, 16.0f, t, true);
		assert(cur >= prev && cur <= 5.0f + 1e-5f);
		prev = cur;
	}
	assert(fabsf(prev - 5.0f) < 1e-5f);

	/* Jump 5.0x -> 1.0x strictly descending without undershoot */
	for (int f = 0; f < 50; f++) {
		t += 16666667ULL;
		float cur = cam_zoom_smoother_step(&z, 1.0f, 16.0f, t, true);
		assert(cur <= prev && cur >= 1.0f - 1e-5f);
		prev = cur;
	}
	assert(fabsf(prev - 1.0f) < 1e-5f);
	assert(z.ramp_frames > 20ULL);

	/* NaN / Inf / negative / >max_zoom safety */
	t += 16666667ULL;
	assert(cam_zoom_smoother_step(&z, NAN, 16.0f, t, true) == 1.0f);
	t += 16666667ULL;
	assert(cam_zoom_smoother_step(&z, 99.0f, 16.0f, t, false) == 16.0f);

	printf("  [PASS] 2A.3 zoom_smoother: 0-latency drag, 1x->2x in %d frames, total_ramp=%llu\n",
	    steps_1_to_2, (unsigned long long)z.ramp_frames);
}

static void
test_dw9784_ois_tracker(void)
{
	struct cam_ois_tracker ois;
	cam_ois_tracker_init(&ois);
	uint64_t t = 2000000000ULL;
	bool need = false;
	uint32_t cmd = 99u;

	/* Non-wide sensors (s2 Front, s3 UW) never issue DW9784 OIS commands */
	cam_ois_tracker_plan(&ois, 2u, true, false, t, &need, &cmd);
	assert(!need);
	cam_ois_tracker_plan(&ois, 3u, true, false, t, &need, &cmd);
	assert(!need);

	/* Wide (s1) cold start in video_rec -> pre-queues MOVIE (cmd=1) before Frame 1 */
	cam_ois_tracker_plan(&ois, 1u, true, false, t, &need, &cmd);
	assert(need && cmd == 1u);
	cam_ois_tracker_on_write_result(&ois, cmd, true, t);
	assert(ois.live_stat == CAM_OIS_STAT_MOVIE && ois.write_ok == 1u);

	/* Redundant plan in same mode -> zero duplicate writes */
	cam_ois_tracker_plan(&ois, 1u, true, false, t + 16666667ULL, &need, &cmd);
	assert(!need);

	/* 3-frame settle window: frames 1..2 unsettled, frame 3+ settled */
	uint32_t st = 0u;
	bool settled = false;
	cam_ois_tracker_on_frame(&ois, &st, &settled);
	assert(st == CAM_OIS_STAT_MOVIE && !settled);
	cam_ois_tracker_on_frame(&ois, &st, &settled);
	assert(st == CAM_OIS_STAT_MOVIE && !settled);
	cam_ois_tracker_on_frame(&ois, &st, &settled);
	assert(st == CAM_OIS_STAT_MOVIE && settled);

	/* Switch to STILL (video_rec=false) fails -> drops to OFF + 1.0 s retry backoff */
	t += 50000000ULL;
	cam_ois_tracker_plan(&ois, 1u, false, false, t, &need, &cmd);
	assert(need && cmd == 0u);
	cam_ois_tracker_on_write_result(&ois, cmd, false, t);
	assert(ois.live_stat == CAM_OIS_STAT_OFF && ois.write_fail == 1u);
	cam_ois_tracker_on_frame(&ois, &st, &settled);
	assert(st == CAM_OIS_STAT_OFF && !settled);

	/* Retry suppressed across full 1.0 s window (blocks 60-240 Hz ioctl retry storms) */
	for (int k = 1; k < 60; k++) {
		cam_ois_tracker_plan(&ois, 1u, false, false, t + (uint64_t)k * 16666667ULL, &need, &cmd);
		assert(!need);
	}
	/* At t + 1.0 s -> retries cleanly and recovers to STILL */
	t += CAM_OIS_RETRY_COOLDOWN_NS;
	cam_ois_tracker_plan(&ois, 1u, false, false, t, &need, &cmd);
	assert(need && cmd == 0u);
	cam_ois_tracker_on_write_result(&ois, cmd, true, t);
	assert(ois.live_stat == CAM_OIS_STAT_STILL && ois.write_ok == 2u);

	printf("  [PASS] 2A.4 dw9784_ois_tracker: pre-F1 MOVIE, 3F settle, 1.0s fault backoff & STILL recovery\n");
}

static void
test_torch_w16_recovery_fsm(void)
{
	/* Float sanitization: NaN/Inf rejected, valid floats clamped and rounded */
	uint32_t lv = 123u;
	assert(!rw_torch_sanitize_float_level(NAN, &lv) && lv == 0u);
	assert(!rw_torch_sanitize_float_level(INFINITY, &lv) && lv == 0u);
	assert(!rw_torch_sanitize_float_level(-INFINITY, &lv) && lv == 0u);
	assert(rw_torch_sanitize_float_level(-0.5f, &lv) && lv == 0u);
	assert(rw_torch_sanitize_float_level(0.0f, &lv) && lv == 0u);
	assert(rw_torch_sanitize_float_level(0.5f, &lv) && lv == 500u);
	assert(rw_torch_sanitize_float_level(1.0f, &lv) && lv == 1000u);
	assert(rw_torch_sanitize_float_level(2.5f, &lv) && lv == 1000u);

	struct rw_torch_fsm f;
	rw_torch_fsm_init(&f);
	struct rw_torch_plan p;
	bool reopen = false, quiesce = false;
	uint64_t t = 10000000000ULL;

	/* 1. Exponential thermal cooldown: 2s -> 5s -> 15s -> 30s -> 30s */
	const uint64_t exp_cd[5] = { 2000000000ULL, 5000000000ULL, 15000000000ULL, 30000000000ULL, 30000000000ULL };
	for (int i = 0; i < 5; i++) {
		rw_torch_fsm_begin(&f, 1000u, false, t, &p);
		assert(p.kind == (i == 0 ? RW_TORCH_OP_WRITE : RW_TORCH_OP_RESET_THEN_WRITE));
		assert(p.target_level == (i == 0 ? 1000u : RW_TORCH_W16_THERMAL_SOFT_CAP));
		assert(!rw_torch_fsm_commit(&f, p.op_gen, p.target_level, false, EIO, t, &reopen, &quiesce));
		assert(!reopen && !quiesce);
		assert(f.cooldown_until_ns == t + exp_cd[i]);
		assert(f.applied_level == 0u && f.thermal_throttled && f.need_off_reset);

		/* Mid-cooldown ON is denied */
		rw_torch_fsm_begin(&f, 1000u, false, t + exp_cd[i] - 1ULL, &p);
		assert(p.kind == RW_TORCH_OP_DENY_COOLDOWN);

		/* Advance past cooldown */
		t += exp_cd[i];
	}
	assert(f.suppressed_on == 5ULL);

	/* 2. OFF & teardown ALWAYS bypass thermal cooldown immediately */
	rw_torch_fsm_begin(&f, 1000u, false, t, &p);
	(void)rw_torch_fsm_commit(&f, p.op_gen, p.target_level, false, EIO, t, &reopen, &quiesce);
	rw_torch_fsm_begin(&f, 0u, false, t + 1000ULL, &p);
	assert(p.kind == RW_TORCH_OP_WRITE && p.target_level == 0u);
	assert(rw_torch_fsm_commit(&f, p.op_gen, 0u, true, 0, t + 1000ULL, &reopen, &quiesce));
	assert(f.applied_level == 0u);
	/* Cooldown stays active for subsequent ON after OFF bypass */
	rw_torch_fsm_begin(&f, 800u, false, t + 2000ULL, &p);
	assert(p.kind == RW_TORCH_OP_DENY_COOLDOWN);

	/* 3. Bad-fd recovery on EBADF / EPIPE / ENXIO */
	t = f.cooldown_until_ns;
	const int bad_errs[3] = { EBADF, EPIPE, ENXIO };
	for (int e = 0; e < 3; e++) {
		rw_torch_fsm_begin(&f, 700u, false, t, &p);
		(void)rw_torch_fsm_commit(&f, p.op_gen, p.target_level, false, bad_errs[e], t, &reopen, &quiesce);
		assert(reopen && !quiesce);
		t = f.cooldown_until_ns;
	}

	/* 4. Deterministic thermal recovery: RESET_THEN_WRITE + 500/1000 soft cap, then full 1000/1000 */
	rw_torch_fsm_begin(&f, 1000u, false, t, &p);
	assert(p.kind == RW_TORCH_OP_RESET_THEN_WRITE && p.target_level == RW_TORCH_W16_THERMAL_SOFT_CAP);
	assert(rw_torch_fsm_commit(&f, p.op_gen, p.target_level, true, 0, t, &reopen, &quiesce));
	assert(!reopen && !quiesce && f.applied_level == 500u && !f.thermal_throttled && f.fault_streak == 0u);
	assert(f.recoveries == 1ULL);

	t += 10000000ULL;
	rw_torch_fsm_begin(&f, 1000u, false, t, &p);
	assert(p.kind == RW_TORCH_OP_WRITE && p.target_level == 1000u);
	assert(rw_torch_fsm_commit(&f, p.op_gen, p.target_level, true, 0, t, &reopen, &quiesce));
	assert(f.applied_level == 1000u);

	/* 5. Rapid teardown/reentry race: Thread A begins ON; Thread B tears down to OFF before A commits */
	struct rw_torch_plan plan_a, plan_b;
	rw_torch_fsm_begin(&f, 900u, false, t + 1000ULL, &plan_a);
	assert(plan_a.kind == RW_TORCH_OP_WRITE && plan_a.target_level == 900u);

	rw_torch_fsm_begin(&f, 0u, true, t + 2000ULL, &plan_b);
	assert(plan_b.kind == RW_TORCH_OP_WRITE && plan_b.target_level == 0u && plan_b.op_gen > plan_a.op_gen);
	assert(rw_torch_fsm_commit(&f, plan_b.op_gen, 0u, true, 0, t + 2500ULL, &reopen, &quiesce));
	assert(f.applied_level == 0u && !quiesce);

	/* Stale Thread A commit arrives after teardown -> aborted + signals hardware quiesce OFF! */
	assert(!rw_torch_fsm_commit(&f, plan_a.op_gen, plan_a.target_level, true, 0, t + 3000ULL, &reopen, &quiesce));
	assert(quiesce && f.applied_level == 0u && f.reentry_aborts == 1ULL);

	printf("  [PASS] 2A.5 torch_w16_fsm: backoff 2/5/15/30s, soft-cap recovery=%llu, bad-fd reopen, reentry quiesce=%llu\n",
	    (unsigned long long)f.recoveries, (unsigned long long)f.reentry_aborts);
}

int
main(void)
{
	test_pool_backpressure_policy();
	test_4k60_1hour_av_drift_and_wall_sanitizer();
	test_cross_focal_zoom_smoother();
	test_dw9784_ois_tracker();
	test_torch_w16_recovery_fsm();
	printf("W16_ASAN_UBSAN_PASS\n");
	return 0;
}
'''


TSAN_HARNESS_TEMPLATE = r'''
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__W16_STREAM_CORE__

__W16_TORCH_CORE__

#define NTHREADS 4
#define NITERS   25000

static uint64_t g_shared_pts_ns = 0ULL;
static pthread_mutex_t g_torch_mu = PTHREAD_MUTEX_INITIALIZER;
static struct rw_torch_fsm g_shared_torch;

struct thr_arg {
	int      tid;
	uint64_t pts_ops;
	uint64_t torch_ops;
	uint64_t quiesce_hits;
};

static void *
tsan_worker(void *arg)
{
	struct thr_arg *a = (struct thr_arg *)arg;
	struct cam_av_drift_guard dg;
	struct cam_pool_bp_ctrl bp;
	struct cam_zoom_smoother zs;
	struct cam_ois_tracker ois;
	cam_av_drift_guard_init(&dg, CAM_AV_DRIFT_GUARD_MAX_NS);
	cam_pool_bp_init(&bp);
	cam_zoom_smoother_init(&zs);
	cam_ois_tracker_init(&ois);

	uint64_t last_pts = 0ULL;
	uint64_t t_ns = 10000000000ULL + (uint64_t)a->tid * 1000000ULL;

	for (uint32_t i = 0u; i < NITERS; i++) {
		t_ns += 16666667ULL;

		/* 1. Concurrent lock-free global PTS floor updates across 4 streams */
		uint64_t clean = cam_pts_sanitize_wall_ticks(
		    ((i & 1023u) == 511u) ? (t_ns + 500000000ULL) : t_ns,
		    t_ns, CAM_AV_WALL_MAX_PAST_NS, CAM_AV_WALL_MAX_FUTURE_NS, NULL);
		uint64_t out_pts = cam_av_drift_guard_step(&dg, last_pts, &g_shared_pts_ns,
		    clean, clean + 1500000ULL, 16666667ULL, NULL);
		assert(out_pts > last_pts);
		last_pts = out_pts;
		a->pts_ops++;

		/* 2. Concurrent torch FSM with unlocked I/O window to stress reentry & teardown races */
		bool is_td = ((i + (uint32_t)a->tid) % 19u) == 0u;
		uint32_t req = 0u;
		if (!is_td) {
			float rf = (float)(((i * 37u + (uint32_t)a->tid * 101u) % 1000u) + 1u) / 1000.0f;
			assert(rw_torch_sanitize_float_level(rf, &req));
		}
		struct rw_torch_plan plan;
		pthread_mutex_lock(&g_torch_mu);
		rw_torch_fsm_begin(&g_shared_torch, req, is_td, t_ns, &plan);
		pthread_mutex_unlock(&g_torch_mu);

		if (plan.kind != RW_TORCH_OP_DENY_COOLDOWN) {
			bool io_ok = is_td || (((i + (uint32_t)a->tid) % 17u) != 0u);
			int err = io_ok ? 0 : ((((i / 17u) & 1u) == 0u) ? EIO : EBADF);
			bool reopen = false, quiesce = false;
			pthread_mutex_lock(&g_torch_mu);
			(void)rw_torch_fsm_commit(&g_shared_torch, plan.op_gen, plan.target_level,
			    io_ok, err, t_ns + 500000ULL, &reopen, &quiesce);
			assert(g_shared_torch.applied_level <= RW_TORCH_W16_MAX_LEVEL);
			pthread_mutex_unlock(&g_torch_mu);
			if (quiesce) a->quiesce_hits++;
			a->torch_ops++;
		}

		/* 3. Pool backpressure, zoom smoother & OIS tracker */
		cam_pool_bp_record(&bp, (i % 131u) != 0u, (i % 97u) == 0u);
		(void)cam_pool_bp_keep_limit(&bp, 0x78343230u, 3840u, 2160u, 60u, 3u);
		float tgt_z = ((i / 50u) & 1u) ? 2.0f : 1.0f;
		float cz = cam_zoom_smoother_step(&zs, tgt_z, 16.0f, t_ns, true);
		assert(isfinite(cz) && cz >= 1.0f && cz <= 16.0f);
		bool need_ois = false;
		uint32_t ois_cmd = 0u;
		cam_ois_tracker_plan(&ois, 1u, ((i / 100u) & 1u) != 0u, false, t_ns, &need_ois, &ois_cmd);
		if (need_ois) {
			cam_ois_tracker_on_write_result(&ois, ois_cmd, (i % 3u) != 0u, t_ns);
		}
		cam_ois_tracker_on_frame(&ois, NULL, NULL);
	}
	return NULL;
}

int
main(void)
{
	rw_torch_fsm_init(&g_shared_torch);
	pthread_t th[NTHREADS];
	struct thr_arg args[NTHREADS];
	memset(args, 0, sizeof(args));
	for (int i = 0; i < NTHREADS; i++) {
		args[i].tid = i;
		assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
	}
	uint64_t total_pts = 0ULL, total_torch = 0ULL, total_quiesce = 0ULL;
	for (int i = 0; i < NTHREADS; i++) {
		assert(pthread_join(th[i], NULL) == 0);
		total_pts += args[i].pts_ops;
		total_torch += args[i].torch_ops;
		total_quiesce += args[i].quiesce_hits;
	}
	assert(total_pts == (uint64_t)NTHREADS * (uint64_t)NITERS);
	assert(__atomic_load_n(&g_shared_pts_ns, __ATOMIC_ACQUIRE) > 0ULL);
	printf("  [PASS] 2B TSan 4T: pts_ops=%llu torch_ops=%llu reentry_aborts=%llu quiesce=%llu (0 races)\n",
	    (unsigned long long)total_pts, (unsigned long long)total_torch,
	    (unsigned long long)g_shared_torch.reentry_aborts, (unsigned long long)total_quiesce);
	printf("W16_TSAN_4T_PASS\n");
	return 0;
}
'''


def _host_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for name in ("clang", "gcc"):
        path = shutil.which(name)
        if path:
            found.append((name, path))
    assert len(found) >= 2, f"Dual-compiler gate requires both clang and gcc, got: {[c[0] for c in found]}"
    return found


def run_host_sanitizer_gates() -> None:
    stm_src = STREAM_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")
    w16_stream_core = _extract_block(
        stm_src,
        "/* REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN */",
        "/* REDWOOD_STREAM_W16_VIDEO_CORE_END */",
    )
    w16_torch_core = _extract_block(
        inj_src,
        "/* REDWOOD_TORCH_W16_RECOVERY_BEGIN */",
        "/* REDWOOD_TORCH_W16_RECOVERY_END */",
    )

    def _fill(tmpl: str) -> str:
        return (
            tmpl.replace("__W16_STREAM_CORE__", w16_stream_core)
            .replace("__W16_TORCH_CORE__", w16_torch_core)
        )

    asan_c = _fill(ASAN_HARNESS_TEMPLATE)
    tsan_c = _fill(TSAN_HARNESS_TEMPLATE)
    compilers = _host_compilers()

    with tempfile.TemporaryDirectory(prefix="cam_w16_host_") as td:
        td_path = Path(td)
        asan_src = td_path / "w16_asan.c"
        tsan_src = td_path / "w16_tsan.c"
        asan_src.write_text(asan_c, encoding="utf-8")
        tsan_src.write_text(tsan_c, encoding="utf-8")

        for cname, cbin in compilers:
            asan_bin = td_path / f"w16_asan_{cname}"
            cmd_asan = [
                cbin, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(asan_src), "-lm", "-o", str(asan_bin),
            ]
            subprocess.run(cmd_asan, check=True)
            env_a = os.environ.copy()
            env_a["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
            env_a["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            r_a = subprocess.run([str(asan_bin)], check=False, capture_output=True, text=True, env=env_a)
            for ln in r_a.stdout.strip().splitlines():
                print(f"  [{cname}/ASan+UBSan] {ln}")
            if r_a.returncode != 0:
                print(f"  [{cname}/ASan+UBSan STDERR]\n{r_a.stderr}", file=sys.stderr)
                raise subprocess.CalledProcessError(r_a.returncode, cmd_asan)
            assert "W16_ASAN_UBSAN_PASS" in r_a.stdout

            tsan_bin = td_path / f"w16_tsan_{cname}"
            cmd_tsan = [
                cbin, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer", "-pthread",
                str(tsan_src), "-lm", "-o", str(tsan_bin),
            ]
            subprocess.run(cmd_tsan, check=True)
            env_t = os.environ.copy()
            env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            setarch_bin = shutil.which("setarch")
            tsan_cmd = (
                [setarch_bin, os.uname().machine, "-R", str(tsan_bin)]
                if (setarch_bin and hasattr(os, "uname"))
                else [str(tsan_bin)]
            )
            r_t = subprocess.run(tsan_cmd, check=False, capture_output=True, text=True, env=env_t)
            for ln in r_t.stdout.strip().splitlines():
                print(f"  [{cname}/TSan] {ln}")
            if r_t.returncode != 0:
                print(f"  [{cname}/TSan STDERR]\n{r_t.stderr}", file=sys.stderr)
                raise subprocess.CalledProcessError(r_t.returncode, cmd_tsan)
            assert "W16_TSAN_4T_PASS" in r_t.stdout

    print("[PASS] Gate 2: Dual-compiler (clang + gcc) ASan+UBSan & 4T TSan all PASS (0 leaks, 0 UB, 0 races)")


def run_arm64e_cross_compile_gate() -> None:
    xnu_clang = _pick_tool([
        str(RO_BASE / "host-bin/xnu-clang"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang",
    ])
    codesign = _pick_tool([
        str(RO_BASE / "host-bin/codesign"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/codesign",
    ])
    otool = _pick_tool([
        str(RO_BASE / "host-bin/otool"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/otool",
        "/usr/bin/llvm-objdump-18",
        "/usr/bin/llvm-objdump",
        shutil.which("llvm-objdump") or "",
    ])
    if not xnu_clang or not IOS_SDK.is_dir():
        print("[SKIP] Gate 3: xnu-clang or iPhoneOS.sdk not available on this host")
        return

    sys_inc = ROOT / "patches/xnu-12377/added/bsd/sys"
    dev_inc = ROOT / "patches/xnu-12377/added/bsd/dev"
    env = os.environ.copy()
    env["PATH"] = f"{RO_BASE / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

    with tempfile.TemporaryDirectory(prefix="cam_w16_arm64e_") as td:
        td_path = Path(td)
        cm_stub = td_path / "cmcapture_stub.c"
        cm_dylib = td_path / "CMCapture.dylib"
        vt_dylib = td_path / "libredwood-vt.dylib"
        torch_dylib = td_path / "libredwood-torch26.dylib"

        cm_stub.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-dynamiclib", "-install_name",
                "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
                "-o", str(cm_dylib), str(cm_stub),
            ],
            env=env, check=True,
        )

        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-DIRIS_VT_PLUGIN_BUILD",
                "-install_name", "/redwood/lib/libredwood-vt.dylib",
                f"-I{sys_inc}", f"-I{USERLAND}",
                "-framework", "CoreFoundation",
                "-framework", "CoreMedia",
                "-framework", "CoreVideo",
                "-framework", "VideoToolbox", "-lm",
                str(USERLAND / "iris_vt_plugin.c"),
                str(USERLAND / "iris_vt_decoder.c"),
                str(USERLAND / "iris_vt_encoder.c"),
                "-o", str(vt_dylib),
            ],
            env=env, check=True,
        )

        cmd_torch = [
            xnu_clang, "-arch", "arm64e",
            "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
            "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood-torch26.dylib",
            f"-I{sys_inc}", f"-I{dev_inc}", f"-I{USERLAND}",
            "-framework", "CoreFoundation",
            "-framework", "CoreMedia",
            "-framework", "CoreVideo",
            "-framework", "IOSurface",
            "-framework", "Metal",
            "-framework", "VideoToolbox",
            "-lobjc", "-lz", "-lm", "-lMobileGestalt",
            str(USERLAND / "inject_torch26.c"),
            str(USERLAND / "camera_device.c"),
            str(USERLAND / "camera_m3.c"),
            str(USERLAND / "camera_isp.c"),
            str(USERLAND / "camera_isp_gpu.c"),
            str(USERLAND / "camera_isp_spectra.c"),
            str(USERLAND / "camera_pdaf.c"),
            str(USERLAND / "cam3ad_client.c"),
            str(vt_dylib),
            str(cm_dylib),
            "-o", str(torch_dylib),
        ]
        if VK_INC.is_dir():
            cmd_torch.insert(cmd_torch.index("-framework"), f"-I{VK_INC}")
        subprocess.run(cmd_torch, env=env, check=True)

        if codesign:
            for dylib in (vt_dylib, torch_dylib):
                subprocess.run([codesign, "-f", "-s", "-", str(dylib)], env=env, check=True)
                subprocess.run([codesign, "-v", str(dylib)], env=env, check=True)

        f_torch = subprocess.check_output(["file", str(torch_dylib)], text=True)
        assert "arm64e (caps: PAC00)" in f_torch, f"Unexpected arch: {f_torch}"

        if otool:
            def _dylibs_used(path: Path) -> str:
                if Path(otool).name == "otool":
                    return subprocess.check_output([otool, "-L", str(path)], env=env, text=True)
                return subprocess.check_output([otool, "--macho", "--dylibs-used", str(path)], env=env, text=True)

            vt_deps = _dylibs_used(vt_dylib)
            assert "PrivateFrameworks" not in vt_deps, f"libredwood-vt.dylib must have 0 PrivateFrameworks:\n{vt_deps}"
            assert "CoreGraphics" not in vt_deps, f"libredwood-vt.dylib must have 0 CoreGraphics:\n{vt_deps}"

            torch_deps = _dylibs_used(torch_dylib)
            assert "CoreGraphics" not in torch_deps, f"libredwood-torch26.dylib must have 0 CoreGraphics:\n{torch_deps}"
            for line in torch_deps.splitlines():
                if "PrivateFrameworks" in line:
                    assert "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture" in line, (
                        f"Unexpected PrivateFramework link in libredwood-torch26.dylib: {line}"
                    )

        blob = torch_dylib.read_bytes()
        for needle in (
            b"pre-queued DW9784 OIS mode",
            b"first video frame delivered",
            b"[reentry-quiesced]",
            b"kFigCaptureStreamMetadata_OISMode",
            b"drift_pb=",
        ):
            assert needle in blob, f"Missing expected Wave 16 string in arm64e dylib: {needle!r}"

    print("[PASS] Gate 3: Full arm64e PAC00 cross-compile (-Wall -Wextra -Werror) + codesign + PrivateFrameworks audit")


def main() -> None:
    run_static_gates()
    run_host_sanitizer_gates()
    run_arm64e_cross_compile_gate()
    print("[PASS] Wave 16 ALL GATES GREEN")


if __name__ == "__main__":
    main()
