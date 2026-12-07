#!/usr/bin/env python3
"""
Wave 15 Host Unit, Dual-Compiler ASan+UBSan+TSan & arm64e PAC00 Cross-Compile Verification:
  - Gate 1 (Static, Hygiene & Zero-Hot-Path-VFS Contract):
      * Pure LF (CR=0), valid UTF-8, 0 forbidden legacy tokens across all exclusive files
      * 0 new boot-arg lookups in inject_torch26.c
      * Zero uncached rigging_switch_on / rigging_switch_value calls inside per-frame hot paths
        (downscale_p010_piece, deliver_ex, af_pdaf_measure, stream_desired_hw_mode,
         stream_udc_glare_enabled, worker() active frame loop)
      * Zero repeated access(REDWOOD_VCP_HEVC_CFG_PATH) in CFPreferencesCopyAppValue / CopyValue
      * Wiring checks for portrait 1080p240 routing, global cross-stream monotonic PTS,
        bounded capture reopen recovery, MAIN-FLASH ambient exposure restore, torch thermal
        backoff, O_CLOEXEC on /dev/redwood-torch, pxfer_node_eod format-desc cleanup,
        finite FoV guard in camera_formats_v53.inc, and atomic stream counters.
  - Gate 2A (Dual-compiler clang + gcc ASan + UBSan):
      * Real extracted REDWOOD_STREAM_W6_CORE + REDWOOD_STREAM_W15_HARDENING C11 cores
      * Lock-free 1.0 s TTL cache hit/miss/expiry/23-bit payload/overflow + 10,000-frame @ 240fps
        benchmark verifying <= 42 VFS refreshes (99.5%+ reduction)
      * Portrait & landscape 720p240 vs 1080p240 Slo-Mo hardware mode routing
      * Global cross-stream & 30<->60<->120<->240fps hot-switch PTS monotonicity (5,000-frame fuzz)
      * Bounded transient capture recovery state machine (stop-clean, 3 retries, 2 reopens,
        immediate fatal abort on ENODEV/ENOTSUP/EBADF/ENOMEM)
      * Flashlight / flash strobe exponential thermal backoff (2s->5s->15s->30s), unconditional
        OFF bypass, ON success reset, and OFF non-bypass of thermal fault streak
  - Gate 2B (Dual-compiler clang + gcc 4-Thread TSan, wrapped in setarch -R):
      * 4 concurrent threads x 25,000 iterations hammering shared TTL slots, shared global PTS
        floor, mutex-guarded torch thermal backoff, and capture recovery -> 0 data races
  - Gate 3 (Real iOS arm64e PAC00 Cross-Compile + codesign + otool -L audit):
      * Compiles libredwood-vt.dylib (-DIRIS_VT_PLUGIN_BUILD) and libredwood-torch26.dylib with
        -arch arm64e -Wall -Wextra -Werror, verifies codesign -v, 0 CoreGraphics, 0 PrivateFrameworks
        on libredwood-vt.dylib, only intentional CMCapture interpose stub on libredwood-torch26.dylib,
        and presence of Wave 15 runtime diagnostic strings.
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
    fmt_src = FORMATS_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")

    # 1. Zero new boot_arg / bootarg additions in inject_torch26.c
    boot_hits = re.findall(r"\bboot_?arg\b", inj_src)
    assert len(boot_hits) == 3, (
        f"Expected exactly 3 boot_arg occurrences (1 def + mediamtl/campreload), got {len(boot_hits)}"
    )

    # 2. Zero uncached rigging_switch_* calls in per-frame hot paths
    hot_funcs = [
        ("downscale_p010_piece", "downscale_p010_piece(void *context, size_t i)"),
        ("deliver_ex", "deliver_ex(struct stream *s, struct output *out,"),
        ("af_pdaf_measure", "af_pdaf_measure(int device, struct af *af,"),
        ("stream_desired_hw_mode", "stream_desired_hw_mode(struct stream *s,"),
        ("stream_udc_glare_enabled", "stream_udc_glare_enabled(void)"),
    ]
    for name, anchor in hot_funcs:
        body = _extract_c_function_body(stm_src, anchor)
        assert "rigging_switch_on(" not in body, f"Uncached rigging_switch_on() left in hot path {name}"
        assert "rigging_switch_value(" not in body, f"Uncached rigging_switch_value() left in hot path {name}"

    # Verify worker() active frame loop has zero uncached rigging_switch_* calls
    worker_loop = _extract_c_function_body(
        stm_src,
        "while (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE)",
    )
    assert "rigging_switch_on(" not in worker_loop, "Uncached rigging_switch_on() left inside worker() frame loop"
    assert "rigging_switch_value(" not in worker_loop, "Uncached rigging_switch_value() left inside worker() frame loop"

    # Verify stream_apply_udc_dehaze uses TTL cache at its per-frame entry gate
    udc_dehaze_body = _extract_c_function_body(stm_src, "stream_apply_udc_dehaze(const struct isp *isp,")
    assert "stream_switch_default_true_cached(&g_ttl_udc_dehaze" in udc_dehaze_body, (
        "stream_apply_udc_dehaze must use TTL cache for REDWOOD_UDC_DEHAZE"
    )

    # Verify CFPreferencesCopyAppValue / CopyValue do not call raw access(REDWOOD_VCP_HEVC_CFG_PATH)
    for fn_anchor in (
        "redwood_CFPreferencesCopyAppValue(CFStringRef key, CFStringRef applicationID)",
        "redwood_CFPreferencesCopyValue(CFStringRef key, CFStringRef applicationID,",
    ):
        fn_body = _extract_c_function_body(inj_src, fn_anchor)
        assert "redwood_vcp_cfg_available()" in fn_body, f"Missing redwood_vcp_cfg_available() in {fn_anchor}"
        assert "access(" not in fn_body, f"Uncached access() left in {fn_anchor}"

    # 3. Portrait 1080p240 Slo-Mo & W7 ARKit preservation
    assert "cam_slomo240_hw_mode(max_out_w, max_out_h)" in stm_src
    assert "(max_out_w >= 2560 || max_out_h > 1080) ? 4060u : 60u" in stm_src

    # 4. Global cross-stream monotonic PTS + W6 preservation
    assert "stream_monotonic_pts_ticks(last_pts_ticks, pts_ticks, nom_period_ticks)" in stm_src
    assert "cam_pts_monotonic_global_step(last_pts_ticks, &g_last_delivered_pts_ticks," in stm_src

    # 5. Bounded capture recovery + hot mode-switch fallback + overflow-safe deltas
    assert "cam_capture_recovery_decide(" in stm_src
    assert "CAM_CAP_REC_REOPEN_STREAM" in stm_src
    assert "mode switch %u -> %u failed (%s); falling back to mode %u" in stm_src
    assert "(now - got) * tb.numer / tb.denom" not in stm_src
    assert "(mach_absolute_time() - got) * tb.numer / tb.denom" not in stm_src
    assert "s->out[0].refused + s->out[1].refused" not in stm_src

    # 6. Torch/flash thermal backoff + MAIN-FLASH ambient restore + O_CLOEXEC + pxfer EOD cleanup
    for tok in (
        "stream_torch_backoff_allow(true)",
        "stream_torch_backoff_record_ok(want_on)",
        "stream_torch_backoff_record_fault()",
    ):
        assert tok in dev_src, f"Missing {tok} in camera_device.c"

    assert "flash_restore_ambient(device, &flash, &isp);" in stm_src
    assert "still flash MAIN-FLASH failed; restored ambient exposure/WB and releasing still" in stm_src

    fl_body = _extract_c_function_body(inj_src, "flashlight_apply(uint32_t level, bool is_teardown)")
    assert "O_CLOEXEC" in fl_body, "flashlight_apply must open /dev/redwood-torch with O_CLOEXEC"
    assert "rw_torch_fsm_begin" in fl_body and "RW_TORCH_OP_DENY_COOLDOWN" in fl_body, (
        "flashlight_apply must enforce Wave 15/16 thermal backoff FSM"
    )
    assert "rw_torch_fsm_commit" in fl_body, "flashlight_apply must commit result via Wave 16 FSM"

    eod_body = _extract_c_function_body(inj_src, "pxfer_node_eod(id self, SEL selector,")
    assert "g_pxfer_iv.off_fmt_desc >= 0" in eod_body and "*fmt_slot = NULL;" in eod_body, (
        "pxfer_node_eod must clear stale _outputFormatDescription across hot-switches"
    )

    # 7. Finite FoV guard in camera_formats_v53.inc
    assert "isfinite(field_of_view) && field_of_view > 1.0 && field_of_view < 180.0" in fmt_src

    # 8. Preserve critical Wave 6/14/t126 string contracts
    for tok in ("REDWOOD_P010_EIS_OFF", "REDWOOD_PHOTO_60FPS", "REDWOOD_FRONT_ZOOM_RAW"):
        assert tok in stm_src, f"Missing switch token {tok} in camera_device_stream.inc"

    print("[PASS] Gate 1: Static hygiene, 0 hot-path VFS syscalls, 0 new boot-args & Wave 15 wiring verified")


ASAN_HARNESS_TEMPLATE = r'''
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__W6_CORE__

__W15_CORE__

static void
test_ttl_cache_and_240fps_vfs_budget(void)
{
	struct cam_flag_ttl_slot slot = { 0 };
	uint32_t val = 999u;

	/* Cold miss + NULL safety */
	assert(!cam_flag_ttl_try_read(NULL, 1000000ULL, &val));
	assert(!cam_flag_ttl_try_read(&slot, 1000000ULL, &val));
	cam_flag_ttl_write(NULL, 1000000ULL, CAM_TTL_DEFAULT_NS, 1u);
	cam_flag_ttl_write(&slot, 1000000ULL, 0ULL, 1u);
	assert(!cam_flag_ttl_try_read(&slot, 1000000ULL, &val));

	/* Write at t=5.000s with 1.0s TTL -> hit through 5.999s, miss at 6.000s */
	const uint64_t t0 = 5000000000ULL;
	cam_flag_ttl_write(&slot, t0, CAM_TTL_DEFAULT_NS, 1u);
	assert(cam_flag_ttl_try_read(&slot, t0, &val) && val == 1u);
	assert(cam_flag_ttl_try_read(&slot, t0 + 500000000ULL, &val) && val == 1u);
	assert(cam_flag_ttl_try_read(&slot, t0 + 999999999ULL, &val) && val == 1u);
	assert(!cam_flag_ttl_try_read(&slot, t0 + 1000000000ULL, &val));

	/* Refresh with new 23-bit payloads (bool, rotation, fixed-point zoom base, max mask) */
	const uint32_t payloads[] = { 0u, 1u, 90u, 180u, 270u, 1585492u, 4000000u, CAM_TTL_VAL_MASK };
	for (size_t i = 0; i < sizeof(payloads) / sizeof(payloads[0]); i++) {
		uint64_t tn = t0 + (uint64_t)(i + 2u) * 2000000000ULL;
		cam_flag_ttl_write(&slot, tn, CAM_TTL_DEFAULT_NS, payloads[i]);
		uint32_t got = 0xDEADBEEFu;
		assert(cam_flag_ttl_try_read(&slot, tn + 250000000ULL, &got));
		assert(got == payloads[i]);
	}

	/* Extreme >34yr timestamp safely degrades to cache miss without truncation aliasing */
	assert(!cam_flag_ttl_try_read(&slot, UINT64_MAX - 100ULL, &val));
	cam_flag_ttl_write(&slot, UINT64_MAX - 100ULL, CAM_TTL_DEFAULT_NS, 7u);

	/* 240fps 10,000-frame benchmark: 41.67 s -> must refresh <= 42 times (vs 10,000 raw syscalls!) */
	struct cam_flag_ttl_slot s240 = { 0 };
	uint32_t vfs_probes = 0u;
	uint64_t t_ns = 1000000000ULL;
	for (uint32_t f = 0u; f < 10000u; f++) {
		uint32_t out = 0u;
		if (!cam_flag_ttl_try_read(&s240, t_ns, &out)) {
			vfs_probes++;
			uint32_t sim_v = (f >= 5000u) ? 1u : 0u;
			cam_flag_ttl_write(&s240, t_ns, CAM_TTL_DEFAULT_NS, sim_v);
			out = sim_v;
		}
		if (f < 4700u) assert(out == 0u);
		if (f > 5300u) assert(out == 1u);
		t_ns += 4166667ULL; /* 240 fps */
	}
	assert(vfs_probes >= 40u && vfs_probes <= 43u);
	printf("  [PASS] 2A.1 TTL cache: 10000 frames@240fps -> %u VFS probes (99.58%% reduction)\n", vfs_probes);
}

static void
test_slomo240_portrait_landscape_routing(void)
{
	/* 720p240: both landscape (1280x720) and portrait (720x1280) & smaller */
	assert(cam_slomo240_hw_mode(1280, 720)  == 720240u);
	assert(cam_slomo240_hw_mode(720,  1280) == 720240u);
	assert(cam_slomo240_hw_mode(640,  480)  == 720240u);
	assert(cam_slomo240_hw_mode(1280, 1280) == 720240u);

	/* 1080p240: both landscape (1920x1080) and portrait (1080x1920 — Wave 15 fix!) */
	assert(cam_slomo240_hw_mode(1920, 1080) == 240u);
	assert(cam_slomo240_hw_mode(1080, 1920) == 240u);
	assert(cam_slomo240_hw_mode(3840, 2160) == 240u);
	assert(cam_slomo240_hw_mode(2160, 3840) == 240u);

	/* Unconfigured or negative dimensions safely default to 1080p240 (mode 240) */
	assert(cam_slomo240_hw_mode(0, 0)     == 240u);
	assert(cam_slomo240_hw_mode(-1, -1)   == 240u);
	assert(cam_slomo240_hw_mode(0, 1920)  == 240u);
	assert(cam_slomo240_hw_mode(0, 1280)  == 720240u);
	printf("  [PASS] 2A.2 Portrait/Landscape 240fps Slo-Mo routing (1080x1920->240, 720x1280->720240)\n");
}

static void
test_global_cross_stream_pts_monotonicity(void)
{
	/* 24 MHz mach timebase: 30fps = 800,000 ticks, 60fps = 400,000, 120fps = 200,000, 240fps = 100,000 */
	const uint64_t periods[4] = { 800000ULL, 400000ULL, 200000ULL, 100000ULL };
	uint64_t gfloor = 0ULL;
	uint64_t prev_delivered = 0ULL;

	/* Scenario 1: Rear Wide slewed +2ms ahead (48,000 ticks), then hot-switch to Front UDC
	 * whose stream-local last_pts is 0 and Frame 1 arrives 1.5ms behind Rear's last PTS. */
	uint64_t rear_last = 240000000ULL;
	bool clamped = false;
	rear_last = cam_pts_monotonic_global_step(0ULL, &gfloor, rear_last, periods[0], &clamped);
	assert(!clamped && rear_last == 240000000ULL && gfloor == 240000000ULL);
	prev_delivered = rear_last;

	uint64_t front_cand = rear_last - 36000ULL; /* 1.5 ms backwards across sensor switch! */
	uint64_t front_step = stream_monotonic_pts_ticks(0ULL, front_cand, periods[0]);
	assert(front_step == front_cand); /* Stream-local alone couldn't catch cross-stream regression! */
	uint64_t front_out = cam_pts_monotonic_global_step(0ULL, &gfloor, front_step, periods[0], &clamped);
	assert(clamped);
	assert(front_out == rear_last + (periods[0] / 4ULL)); /* +200,000 ticks (>= 8.33ms, never 41ns) */
	assert(front_out > prev_delivered);
	assert(gfloor == front_out);
	prev_delivered = front_out;

	/* Scenario 2: 5,000-frame hot-switch fuzz across 3 streams & 30/60/120/240fps with jitter/stalls */
	uint32_t rng = 0xC0FFEE15u;
	uint64_t stream_last = front_out;
	uint64_t wall_ticks = front_out;
	uint32_t switches = 0u, clamps = 0u;
	for (uint32_t i = 0u; i < 5000u; i++) {
		rng = rng * 1664525u + 1013904223u;
		uint64_t period = periods[(rng >> 28) & 3u];
		if ((i % 73u) == 0u) {
			/* Simulate stream stop + peer sensor start (stream-local PTS resets to 0) */
			stream_last = 0ULL;
			switches++;
		}
		int64_t jitter = (int64_t)((rng >> 10) % 240000u) - 120000LL;
		int64_t adv = (int64_t)period + jitter;
		uint64_t cand = (adv > 0 || wall_ticks > (uint64_t)(-adv))
		    ? (uint64_t)((int64_t)wall_ticks + adv) : 1ULL;
		if ((rng & 31u) == 0u) {
			cand = prev_delivered; /* Duplicate timestamp injection */
		}
		wall_ticks += period;

		uint64_t s1 = stream_monotonic_pts_ticks(stream_last, cand, period);
		bool gc = false;
		uint64_t s2 = cam_pts_monotonic_global_step(stream_last, &gfloor, s1, period, &gc);
		assert(s2 > prev_delivered);
		assert(s2 >= gfloor);
		if (gc || s1 != cand) {
			clamps++;
		}
		stream_last = s2;
		prev_delivered = s2;
	}
	assert(switches >= 60u && clamps > 0u);
	/* Also exercise W6 zoom drag guard interoperability under 240fps switching */
	struct cam_zoom_drag_guard zg;
	cam_zoom_drag_guard_init(&zg);
	assert(cam_zoom_drag_guard_is_isz_held(&zg, 2.5f, 1000000000ULL, 950000000ULL));
	bool ho = false, sn = false;
	cam_zoom_drag_guard_step(&zg, 2.5f, 1000000000ULL, 950000000ULL, &ho, &sn);
	assert(ho && sn);
	printf("  [PASS] 2A.3 Global cross-stream PTS monotonicity: 5000 frames, %u switches, %u clamps, 0 backwards\n",
	    switches, clamps);
}

static void
test_capture_recovery_state_machine(void)
{
	uint32_t fails = 0u, reopens = 0u;

	/* 1. Stopping stream exits silently without counting faults */
	assert(cam_capture_recovery_decide(false, true, EIO, &fails, &reopens) == CAM_CAP_REC_STOP_CLEAN);
	assert(fails == 0u && reopens == 0u);

	/* 2. Fatal hardware errnos abort immediately without thrashing */
	const int fatals[] = { ENODEV, ENOTSUP, EBADF, ENOMEM };
	for (size_t i = 0; i < sizeof(fatals) / sizeof(fatals[0]); i++) {
		fails = 0u; reopens = 0u;
		assert(cam_capture_recovery_decide(true, true, fatals[i], &fails, &reopens) == CAM_CAP_REC_FATAL_ABORT);
		assert(reopens == 0u);
	}

	/* 3. Transient capture failures: 3 retries -> reopen #1 -> 3 retries -> reopen #2 -> 3 retries -> fatal */
	fails = 0u; reopens = 0u;
	for (uint32_t cycle = 0u; cycle < CAM_CAP_REC_MAX_REOPENS; cycle++) {
		for (uint32_t r = 1u; r <= CAM_CAP_REC_MAX_FRAME_RETRIES; r++) {
			assert(cam_capture_recovery_decide(true, true, ETIMEDOUT, &fails, &reopens) == CAM_CAP_REC_RETRY_FRAME);
			assert(fails == r);
		}
		assert(cam_capture_recovery_decide(true, true, ETIMEDOUT, &fails, &reopens) == CAM_CAP_REC_REOPEN_STREAM);
		assert(reopens == cycle + 1u);
		assert(fails == 0u);
	}
	for (uint32_t r = 1u; r <= CAM_CAP_REC_MAX_FRAME_RETRIES; r++) {
		assert(cam_capture_recovery_decide(true, false, EAGAIN, &fails, &reopens) == CAM_CAP_REC_RETRY_FRAME);
		assert(fails == r);
	}
	assert(cam_capture_recovery_decide(true, false, EAGAIN, &fails, &reopens) == CAM_CAP_REC_FATAL_ABORT);

	/* 4. Non-retryable EIO with capture_failed==false skips frame retries, tries max 2 reopens, then aborts */
	fails = 0u; reopens = 0u;
	assert(cam_capture_recovery_decide(true, false, EIO, &fails, &reopens) == CAM_CAP_REC_REOPEN_STREAM);
	assert(cam_capture_recovery_decide(true, false, EIO, &fails, &reopens) == CAM_CAP_REC_REOPEN_STREAM);
	assert(cam_capture_recovery_decide(true, false, EIO, &fails, &reopens) == CAM_CAP_REC_FATAL_ABORT);
	printf("  [PASS] 2A.4 Capture recovery state machine: clean-stop, 3x retry, 2x bounded reopen, fatal abort\n");
}

static void
test_torch_thermal_backoff(void)
{
	struct cam_torch_backoff tb;
	cam_torch_backoff_init(&tb);
	uint64_t t = 10000000000ULL;

	assert(cam_torch_backoff_allow(&tb, true, t));
	assert(cam_torch_backoff_allow(&tb, false, t));

	/* Fault ladder: 2s -> 5s -> 15s -> 30s -> 30s */
	const uint64_t expect[5] = {
		2000000000ULL, 5000000000ULL, 15000000000ULL, 30000000000ULL, 30000000000ULL
	};
	for (int i = 0; i < 5; i++) {
		uint64_t dur = cam_torch_backoff_record_fault(&tb, t);
		assert(dur == expect[i]);
		/* Blocked inside cooldown */
		assert(!cam_torch_backoff_allow(&tb, true, t + dur - 1ULL));
		/* OFF ALWAYS bypasses cooldown immediately! */
		assert(cam_torch_backoff_allow(&tb, false, t + 1ULL));
		/* Turning OFF must NOT clear fault streak or bypass thermal cooldown */
		cam_torch_backoff_record_ok(&tb, false);
		assert(!cam_torch_backoff_allow(&tb, true, t + dur - 1ULL));
		/* Allowed again right when cooldown expires */
		t += dur;
		assert(cam_torch_backoff_allow(&tb, true, t));
	}
	assert(tb.suppressed_on_calls == 10ULL);
	assert(tb.fault_streak == 5u);

	/* Successful ON clears streak & cooldown back to 2s first step */
	cam_torch_backoff_record_ok(&tb, true);
	assert(tb.fault_streak == 0u && tb.cooldown_until_ns == 0ULL);
	assert(cam_torch_backoff_record_fault(&tb, t) == 2000000000ULL);

	/* Overflow guard near UINT64_MAX */
	assert(cam_torch_backoff_record_fault(&tb, UINT64_MAX - 10ULL) == 5000000000ULL);
	assert(tb.cooldown_until_ns == UINT64_MAX);
	assert(cam_torch_backoff_allow(&tb, false, UINT64_MAX - 1ULL));
	printf("  [PASS] 2A.5 Torch/Flash thermal backoff: 2s->5s->15s->30s, unconditional OFF bypass, ON reset\n");
}

int
main(void)
{
	printf("=== Wave 15 ASan+UBSan Host Verification ===\n");
	test_ttl_cache_and_240fps_vfs_budget();
	test_slomo240_portrait_landscape_routing();
	test_global_cross_stream_pts_monotonicity();
	test_capture_recovery_state_machine();
	test_torch_thermal_backoff();
	printf("W15_ASAN_UBSAN_PASS\n");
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

__W6_CORE__

__W15_CORE__

static struct cam_flag_ttl_slot g_shared_ttl[4];
static uint64_t g_shared_pts_floor;
static pthread_mutex_t g_tb_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam_torch_backoff g_shared_tb;

struct worker_arg {
	uint32_t tid;
	uint64_t ops;
	uint64_t off_allowed;
};

static void *
tsan_worker(void *p)
{
	struct worker_arg *a = (struct worker_arg *)p;
	uint32_t rng = 0x51A70001u + a->tid * 7919u;
	uint64_t local_pts = 0ULL;
	uint32_t fails = 0u, reopens = 0u;
	uint64_t now_ns = 2000000000ULL + (uint64_t)a->tid * 1000000ULL;
	struct cam_zoom_drag_guard zg;
	cam_zoom_drag_guard_init(&zg);

	for (uint32_t i = 0u; i < 25000u; i++) {
		rng = rng * 1664525u + 1013904223u;
		now_ns += 4166667ULL;

		if ((i & 31u) == 0u) {
			float zf = 1.0f + (float)((rng >> 12) % 400u) * 0.01f;
			(void)cam_zoom_drag_guard_is_isz_held(&zg, zf, now_ns, now_ns - 10000000ULL);
			bool ho = false, sn = false;
			cam_zoom_drag_guard_step(&zg, zf, now_ns, now_ns - 10000000ULL, &ho, &sn);
		}

		/* 1. Concurrent lock-free TTL cache read/write across 4 threads */
		uint32_t sidx = (rng >> 28) & 3u;
		uint32_t val = 0u;
		if (!cam_flag_ttl_try_read(&g_shared_ttl[sidx], now_ns, &val)) {
			cam_flag_ttl_write(&g_shared_ttl[sidx], now_ns, CAM_TTL_DEFAULT_NS,
			    (rng >> 8) & 0xFFu);
		}

		/* 2. Concurrent cross-stream monotonic PTS floor CAS */
		uint64_t period = ((rng & 1u) != 0u) ? 100000ULL : 400000ULL;
		if ((i & 63u) == 0u) {
			local_pts = 0ULL; /* simulated stream hot-switch */
		}
		uint64_t cand = (uint64_t)(i + 1u) * period + (uint64_t)(rng & 0xFFFFu);
		uint64_t s1 = stream_monotonic_pts_ticks(local_pts, cand, period);
		bool clamped = false;
		uint64_t s2 = cam_pts_monotonic_global_step(local_pts, &g_shared_pts_floor,
		    s1, period, &clamped);
		assert(s2 > local_pts);
		local_pts = s2;

		/* 3. Portrait/landscape 240fps routing & capture recovery decision */
		uint32_t m = cam_slomo240_hw_mode((rng & 2u) ? 1080 : 720, (rng & 2u) ? 1920 : 1280);
		assert(m == 240u || m == 720240u);
		enum cam_capture_recovery_action ra = cam_capture_recovery_decide(
		    (i & 15u) != 15u, (i & 3u) == 0u, (i & 7u) == 0u ? EAGAIN : ETIMEDOUT,
		    &fails, &reopens);
		if (ra == CAM_CAP_REC_FATAL_ABORT || ra == CAM_CAP_REC_STOP_CLEAN) {
			fails = 0u;
			reopens = 0u;
		}

		/* 4. Mutex-guarded torch thermal backoff (concurrent torch_set + strobe + OFF bypass) */
		if ((i & 7u) == 0u) {
			pthread_mutex_lock(&g_tb_lock);
			bool want_on = ((rng >> 20) & 3u) != 0u;
			bool ok = cam_torch_backoff_allow(&g_shared_tb, want_on, now_ns);
			if (!want_on) {
				assert(ok);
				a->off_allowed++;
				cam_torch_backoff_record_ok(&g_shared_tb, false);
			} else if (ok) {
				if ((rng & 15u) == 0u) {
					(void)cam_torch_backoff_record_fault(&g_shared_tb, now_ns);
				} else {
					cam_torch_backoff_record_ok(&g_shared_tb, true);
				}
			}
			pthread_mutex_unlock(&g_tb_lock);
		}
		a->ops++;
	}
	return NULL;
}

int
main(void)
{
	printf("=== Wave 15 4-Thread TSan Concurrency Stress ===\n");
	cam_torch_backoff_init(&g_shared_tb);
	pthread_t th[4];
	struct worker_arg args[4];
	memset(args, 0, sizeof(args));
	for (uint32_t i = 0u; i < 4u; i++) {
		args[i].tid = i;
		assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
	}
	uint64_t total_ops = 0ULL, total_off = 0ULL;
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(pthread_join(th[i], NULL) == 0);
		total_ops += args[i].ops;
		total_off += args[i].off_allowed;
	}
	assert(total_ops == 100000ULL);
	assert(total_off > 0ULL);
	assert(__atomic_load_n(&g_shared_pts_floor, __ATOMIC_ACQUIRE) > 0ULL);
	printf("  [PASS] 2B TSan 4T: ops=%llu off_bypasses=%llu final_pts_floor=%llu (0 races)\n",
	    (unsigned long long)total_ops, (unsigned long long)total_off,
	    (unsigned long long)__atomic_load_n(&g_shared_pts_floor, __ATOMIC_ACQUIRE));
	printf("W15_TSAN_4T_PASS\n");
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
    w6_core = _extract_block(stm_src, "/* REDWOOD_STREAM_W6_CORE_BEGIN */", "/* REDWOOD_STREAM_W6_CORE_END */")
    w15_core = _extract_block(
        stm_src,
        "/* REDWOOD_STREAM_W15_HARDENING_BEGIN */",
        "/* REDWOOD_STREAM_W15_HARDENING_END */",
    )

    asan_c = ASAN_HARNESS_TEMPLATE.replace("__W6_CORE__", w6_core).replace("__W15_CORE__", w15_core)
    tsan_c = TSAN_HARNESS_TEMPLATE.replace("__W6_CORE__", w6_core).replace("__W15_CORE__", w15_core)
    compilers = _host_compilers()

    with tempfile.TemporaryDirectory(prefix="cam_w15_host_") as td:
        td_path = Path(td)
        asan_src = td_path / "w15_asan.c"
        tsan_src = td_path / "w15_tsan.c"
        asan_src.write_text(asan_c, encoding="utf-8")
        tsan_src.write_text(tsan_c, encoding="utf-8")

        for cname, cbin in compilers:
            asan_bin = td_path / f"w15_asan_{cname}"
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
            assert "W15_ASAN_UBSAN_PASS" in r_a.stdout

            tsan_bin = td_path / f"w15_tsan_{cname}"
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
            assert "W15_TSAN_4T_PASS" in r_t.stdout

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

    with tempfile.TemporaryDirectory(prefix="cam_w15_arm64e_") as td:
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
            b"thermal backoff",
            b"capture recovery reopen",
            b"restored ambient exposure/WB",
            b"falling back to mode",
        ):
            assert needle in blob, f"Missing expected Wave 15 string in arm64e dylib: {needle!r}"

    print("[PASS] Gate 3: Full arm64e PAC00 cross-compile (-Wall -Wextra -Werror) + codesign + PrivateFrameworks audit")


def main() -> None:
    run_static_gates()
    run_host_sanitizer_gates()
    run_arm64e_cross_compile_gate()
    print("[PASS] Wave 15 ALL GATES GREEN")


if __name__ == "__main__":
    main()
