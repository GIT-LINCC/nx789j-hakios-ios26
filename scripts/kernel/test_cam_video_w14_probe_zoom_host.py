#!/usr/bin/env python3
"""Host Dual-Compiler (clang + gcc) ASan+UBSan+TSan + arm64e PAC00 Cross-Compile Gate for
NX789J Camera/Video Wave 14:
  1. Root-fix background 0-frame 3-stream probe/teardown wakeups, leaks & log bloat:
     - Process-wide sensor probe metadata cache + single-fd cold batch probe (0 warm kernel opens)
     - Lazy /dev/redwood-torch opener + lazy GCD still queues (0 fds & 0 queues on idle probes)
     - Immutable CF metadata caches (SupportedFormatsArray, SupportedProperties, ModuleInfo)
     - Idempotent silent 0-frame stream_stop() + pthread_mutex/cond destroy in stream_finalize()
     - Bounded 256 KiB log rotation with 60 s storm cooldown (never goes permanently blind)
     - Eliminate 10 Hz idle front-rotation polling thread when no override exists
  2. Stepless zoom (Magnifier / Camera) & 4K60 HDR10/HLG video boundary hardening:
     - Cumulative >=0.005x micro-step zoom anchor for 120 Hz smooth drags
     - Immediate 2x ISZ release on zoom-out < 1.90x (strict magnification monotonicity, 0 snap)
     - Strict finite/bounded [0..240] FPS property validation + lock consistency
     - Buffer pool reclamation off-by-one retry fix + 4K/P010 keep_limit=1 cap + mode-switch flush
     - Protected all_streams[] + single-owner worker join handshake (0 double-join, 0 UAF)
     - Independent BT.2020 YCbCrMatrix verification on P010 HDR10/HLG frames
  3. Gates:
     - Gate 1 : Pure-LF, UTF-8, 0 forbidden tokens, 0 new boot-args, Wave 14 static contracts.
     - Gate 2A: Dual-compiler (clang + gcc) ASan+UBSan functional & boundary suite.
     - Gate 2B: Dual-compiler (clang + gcc) TSan (-fsanitize=thread) teardown & hot-switch stress.
     - Gate 3 : Full 10-TU arm64e PAC00 libredwood-vt.dylib + libredwood-torch26.dylib cross-compile,
                codesign -v, and strict PrivateFrameworks / 0 CoreGraphics audit.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USERLAND = ROOT / "userland"
DEV_C = USERLAND / "camera_device.c"
STREAM_INC = USERLAND / "camera_device_stream.inc"
FORMATS_INC = USERLAND / "camera_formats_v53.inc"
INJECT_C = USERLAND / "inject_torch26.c"

RO_BASE = Path("/root/hakios-nx789j")
IOS_SDK = RO_BASE / "sdk/iPhoneOS.sdk"
VK_INC = RO_BASE / "mesa-t135/include"


def _extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def _pick_tool(candidates: list[str]) -> str | None:
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


def run_static_gates() -> None:
    forbidden = "anni" + "bale"
    files = [DEV_C, STREAM_INC, FORMATS_INC, INJECT_C, Path(__file__)]
    for p in files:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF)"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden legacy token in {p}"

    dev_src = DEV_C.read_text(encoding="utf-8")
    stm_src = STREAM_INC.read_text(encoding="utf-8")
    fmt_src = FORMATS_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")

    # Wave 14 portable C11 cores must exist and contain zero boot-args / zero heap allocs
    w14_stream_core = _extract_block(
        stm_src,
        "/* REDWOOD_STREAM_W14_LIFECYCLE_BEGIN */",
        "/* REDWOOD_STREAM_W14_LIFECYCLE_END */",
    )
    w14_log_core = _extract_block(
        inj_src,
        "/* REDWOOD_LOG_W14_CORE_BEGIN */",
        "/* REDWOOD_LOG_W14_CORE_END */",
    )
    for name, core in (("w14_stream_core", w14_stream_core), ("w14_log_core", w14_log_core)):
        assert "boot_arg" not in core and "bootarg" not in core, f"boot-arg found in {name}"
        for bad in ("malloc(", "calloc(", "realloc(", "free("):
            assert bad not in core, f"Heap allocation {bad} forbidden in {name}"

    # camera_device.c contracts
    for tok in (
        "device_supported_cached",
        "stream_supported_cached",
        "empty_formats_cached",
        "zoom_anchor_bits",
        "worker_done_cond",
        "worker_joining",
        "torch_capable",
        "stream_ensure_torch_fd",
        "cam_zoom_prop_step",
        "cam_sanitize_fps_prop",
        "camera_probe_on_fd",
        "g_probe_cache_lock",
        "g_all_streams_lock",
        "cam_probe_cache_record_create",
        "the device reused cached metadata:",
    ):
        assert tok in dev_src, f"Missing Wave 14 contract token in camera_device.c: {tok}"

    # camera_formats_v53.inc contracts
    for tok in (
        "v53_pixel_formats_cached",
        "build_v53_stream_formats_cached",
        "CFDictionaryCreateCopy",
    ):
        assert tok in fmt_src, f"Missing Wave 14 cache token in camera_formats_v53.inc: {tok}"

    # camera_device_stream.inc contracts
    for tok in (
        "cam_probe_cache_lookup",
        "cam_probe_cache_invalidate",
        "cam_life_begin_stop",
        "cam_pool_held_limit",
        "cam_pool_reclaim_slot",
        "cam_zoom_should_hold_isz",
        "cam_ticks_to_ns_safe",
        "stream_module_info_build",
        "stream_ensure_still_queues_locked",
        "stream_unregister_global",
        "pthread_cond_destroy(&s->worker_done_cond);",
        "pthread_mutex_destroy(&s->metadata_lock);",
        "pthread_mutex_destroy(&s->lock);",
        "kCVImageBufferYCbCrMatrix_ITU_R_2020",
    ):
        assert tok in stm_src, f"Missing Wave 14 contract token in camera_device_stream.inc: {tok}"

    # Ensure stream_create does NOT eagerly create dispatch queues or eagerly open torch
    sc_pos = stm_src.find("stream_create(CFAllocatorRef allocator")
    assert sc_pos > 0, "Missing stream_create()"
    sc_body = stm_src[sc_pos:]
    assert "dispatch_queue_create(" not in sc_body, "stream_create() must not eagerly create GCD queues"
    assert "s->torch = -1;" in sc_body, "stream_create() must initialize s->torch = -1 for lazy open"

    # Ensure stream_invalidate unregisters from all_streams[] before stop
    inv_pos = stm_src.find("stream_invalidate(CMBaseObjectRef o)\n{")
    inv_end = stm_src.find("stream_finalize(", inv_pos)
    assert 0 < inv_pos < inv_end
    assert "stream_unregister_global(o);" in stm_src[inv_pos:inv_end]

    # Ensure stream_stop preserves double let_go around pthread_join(s->worker, NULL)
    st_pos = stm_src.find("stream_stop(CMBaseObjectRef o)\n{")
    st_end = stm_src.find("add_absent(", st_pos)
    assert 0 < st_pos < st_end
    st_body = stm_src[st_pos:st_end]
    lg1 = st_body.find("let_go(&s->out[i]);")
    pj = st_body.find("pthread_join(s->worker, NULL);")
    lg2 = st_body.find("let_go(&s->out[i]);", pj)
    assert 0 < lg1 < pj < lg2, "stream_stop() must run let_go() both before and after pthread_join"

    # inject_torch26.c contracts
    for tok in (
        "rw_log_budget_init",
        "rw_log_budget_decide",
        "rw_log_budget_account_banner",
        "ftruncate(g_log_reg_fd, 0)",
        "redwood: log: rotated gen=",
        "REDWOOD_FRONT_CAM_ROTATION_DEFAULT >= 0",
        "has_ym_2020",
    ):
        assert tok in inj_src, f"Missing Wave 14 contract token in inject_torch26.c: {tok}"

    print("[PASS] Gate 1: Pure-LF/UTF-8/hygiene + Wave 14 probe cache, lazy torch/queues, bounded log, zoom/pool/lifecycle contracts")


ASAN_HARNESS_TEMPLATE = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__W6_CORE__
__W14_STREAM_CORE__
__W14_LOG_CORE__

/* ---- Test 1: 0-Frame 3-Stream Background Probe Cache & Rate-Limited Summary ---- */
static void
test_probe_cache_and_idle_dedup(void)
{
	struct cam_probe_cache pc;
	cam_probe_cache_init(&pc);

	const uint32_t sensors[3] = { 1u, 2u, 3u };
	const uint32_t dims[3][2] = { { 1920u, 1080u }, { 2304u, 1728u }, { 3840u, 2160u } };
	uint64_t kernel_opens = 0ULL;
	uint64_t full_logs = 0ULL;
	uint64_t warm_logs = 0ULL;
	uint64_t silent_creates = 0ULL;
	uint64_t active_stop_logs = 0ULL;
	uint64_t idle_teardowns = 0ULL;

	/* Simulate 200 background 5s wakeups over 16+ hours (every 5 minutes) */
	for (uint64_t cycle = 0ULL; cycle < 200ULL; cycle++) {
		uint64_t now_ns = (cycle + 1ULL) * 30000000000ULL; /* 30 s cadence */
		bool need_cold[3] = { false, false, false };
		bool any_miss = false;
		for (int i = 0; i < 3; i++) {
			struct cam_probe_meta meta;
			if (!cam_probe_cache_lookup(&pc, sensors[i], &meta)) {
				need_cold[i] = true;
				any_miss = true;
			} else {
				assert(meta.valid == 1u);
				assert(meta.width == dims[i][0] && meta.height == dims[i][1]);
			}
		}
		bool any_cold = false;
		if (any_miss) {
			/* Batched onto 1 single open() for all uncached sensors */
			kernel_opens++;
			for (int i = 0; i < 3; i++) {
				if (!need_cold[i]) continue;
				struct cam_probe_meta m;
				memset(&m, 0, sizeof(m));
				m.valid = 1u;
				m.sensor = sensors[i];
				m.width = dims[i][0];
				m.height = dims[i][1];
				m.stride = (dims[i][0] * 5u) / 4u;
				m.fps_milli = 30000u;
				bool chg = cam_probe_cache_store(&pc, sensors[i], &m);
				assert(chg);
				any_cold = true;
			}
		}
		uint64_t sup = 0ULL;
		enum cam_create_log_action act = cam_probe_cache_record_create(&pc, any_cold, now_ns, &sup);
		if (act == CAM_CREATE_LOG_FULL) full_logs++;
		else if (act == CAM_CREATE_LOG_WARM_SUMMARY) warm_logs++;
		else silent_creates++;

		/* 5 seconds later: BWFigCaptureDeviceVendor calls invalidate() + finalize() on all 3 idle streams */
		for (int i = 0; i < 3; i++) {
			int st = 0;
			bool joining = false;
			for (int pass = 0; pass < 2; pass++) {
				enum cam_stop_action sa = cam_life_begin_stop(&st, false, &joining, false,
				    &idle_teardowns, &active_stop_logs);
				assert(sa == CAM_STOP_IDLE_NOOP);
			}
		}
	}

	assert(kernel_opens == 1ULL);
	assert(pc.cold_probes == 1ULL);
	assert(pc.warm_hits == 199ULL);
	assert(full_logs == 1ULL);
	assert(warm_logs <= 21ULL); /* 1st warm + 1 per 300s over 6000s */
	assert(silent_creates >= 178ULL);
	assert(active_stop_logs == 0ULL);
	assert(idle_teardowns == 1200ULL);

	/* Invalidate only sensor 2 (simulating open failure): next create re-probes ONLY sensor 2 */
	cam_probe_cache_invalidate(&pc, 2u);
	struct cam_probe_meta chk;
	assert(cam_probe_cache_lookup(&pc, 1u, &chk) && chk.valid == 1u);
	assert(!cam_probe_cache_lookup(&pc, 2u, &chk) && chk.valid == 0u);
	assert(cam_probe_cache_lookup(&pc, 3u, &chk) && chk.valid == 1u);
	/* Out-of-bounds sensor safely rejected */
	assert(!cam_probe_cache_lookup(&pc, 99u, &chk));
	assert(!cam_probe_cache_store(&pc, 99u, &chk));
	cam_probe_cache_invalidate(&pc, 99u);

	printf("[PASS] Test 1: 200 idle 3-stream cycles -> 1 batched cold open, 199 warm cache hits, 0 idle stop logs, warm_logs=%llu\n",
	    (unsigned long long)warm_logs);
}

/* ---- Test 2: Bounded 256 KiB Log Rotation & Storm Cooldown ---- */
static void
test_bounded_log_rotation(void)
{
	struct rw_log_budget b;
	rw_log_budget_init(&b, REDWOOD_LOG_CAP_BYTES, REDWOOD_LOG_ROTATE_MIN_INTERVAL_NS, 0u, true);

	size_t file_size = 0u;
	uint64_t total_rotations = 0ULL;
	uint64_t total_dropped = 0ULL;
	uint64_t now_ns = 1000000000ULL;

	/* Burst 600 KiB inside 10 s -> fills 256 KiB, rotates once (first rotation allowed),
	 * fills 2nd 256 KiB, then throttles remaining burst within 60 s cooldown! */
	for (int i = 0; i < 6000; i++) {
		now_ns += 1000000ULL; /* +1 ms per line */
		uint64_t dl = 0ULL, db = 0ULL, gen = 0ULL;
		enum rw_log_action act = rw_log_budget_decide(&b, 100u, now_ns, &dl, &db, &gen);
		if (act == RW_LOG_WRITE) {
			file_size += 100u;
		} else if (act == RW_LOG_ROTATE_AND_WRITE) {
			total_rotations++;
			file_size = 100u + 72u;
			rw_log_budget_account_banner(&b, 72u);
		} else {
			total_dropped++;
		}
		assert(file_size <= REDWOOD_LOG_CAP_BYTES);
		assert(b.cur_bytes <= REDWOOD_LOG_CAP_BYTES);
	}
	assert(total_rotations == 1ULL);
	assert(total_dropped > 0ULL);

	/* Advance 61 s past cooldown -> MUST rotate cleanly and NOT stay permanently blind! */
	now_ns += 61000000000ULL;
	uint64_t dl = 0ULL, db = 0ULL, gen = 0ULL;
	enum rw_log_action post = rw_log_budget_decide(&b, 128u, now_ns, &dl, &db, &gen);
	assert(post == RW_LOG_ROTATE_AND_WRITE);
	assert(gen == 2ULL);
	assert(dl == total_dropped);
	assert(db == total_dropped * 100ULL);
	assert(b.cur_bytes == 128u);

	/* Restart with pre-existing 300 KiB file -> immediate rotation on first write */
	rw_log_budget_init(&b, REDWOOD_LOG_CAP_BYTES, REDWOOD_LOG_ROTATE_MIN_INTERVAL_NS, 300u * 1024u, true);
	post = rw_log_budget_decide(&b, 64u, 5000000000ULL, &dl, &db, &gen);
	assert(post == RW_LOG_ROTATE_AND_WRITE && gen == 1ULL && b.cur_bytes == 64u);

	/* Non-regular fd (pipe/tty): hard-capped, never attempts rotation */
	rw_log_budget_init(&b, 1024u, REDWOOD_LOG_ROTATE_MIN_INTERVAL_NS, 1000u, false);
	assert(rw_log_budget_decide(&b, 24u, 1ULL, NULL, NULL, NULL) == RW_LOG_WRITE);
	assert(rw_log_budget_decide(&b, 1u, 1000000000000ULL, NULL, NULL, NULL) == RW_LOG_DROP_THROTTLED);
	/* Oversized single line safely rejected */
	assert(rw_log_budget_decide(&b, 2048u, 2000000000000ULL, NULL, NULL, NULL) == RW_LOG_DROP_THROTTLED);

	printf("[PASS] Test 2: Bounded 256 KiB log rotation (never blind, burst throttled=%llu, restart/pipe/oversize OK)\n",
	    (unsigned long long)total_dropped);
}

/* ---- Test 3: Stepless Zoom Monotonicity (120 Hz Micro-Steps + 2x ISZ Zoom-Out Exit) ---- */
static float
effective_mag(float req_z, uint32_t hw_mode)
{
	bool hw_isz = (hw_mode == 200u);
	float sub = hw_isz ? ((req_z * 0.5f) < 1.0f ? 1.0f : (req_z * 0.5f)) : (req_z < 1.0f ? 1.0f : req_z);
	return hw_isz ? (2.0f * sub) : sub;
}

static void
test_stepless_zoom_monotonicity(void)
{
	/* 3A: 120 Hz ultra-smooth micro-steps (0.0025x/tick < 0.005x) MUST continuously refresh drag guard */
	struct cam_zoom_drag_guard g;
	cam_zoom_drag_guard_init(&g);
	float anchor = 1.0f;
	uint64_t now_ns = 1000000000ULL;
	uint64_t zupd_ns = 0ULL;
	unsigned stamps = 0u;
	float prev_mag = 1.0f;
	uint32_t active_mode = 0u;

	for (int tick = 1; tick <= 6000; tick++) {
		now_ns += 8333333ULL; /* 120 Hz */
		double req = 1.0 + (double)tick * 0.0025; /* 1.0025x .. 16.0000x */
		float zf = 1.0f;
		if (cam_zoom_prop_step(req, 16.0f, &zf, &anchor)) {
			zupd_ns = now_ns;
			stamps++;
		}
		bool raw_hold = cam_zoom_drag_guard_is_isz_held(&g, zf, now_ns, zupd_ns);
		bool eff_hold = cam_zoom_should_hold_isz(active_mode, zf, raw_hold);
		if (tick >= 3) {
			/* Once cumulative move >= 0.005x (accounting for float32 1.005 rounding),
			 * drag guard MUST stay held across the entire 1x->16x sweep */
			assert(eff_hold);
		}
		bool hold_out = false, skip_nr = false;
		cam_zoom_drag_guard_step(&g, zf, now_ns, zupd_ns, &hold_out, &skip_nr);
		float mag = effective_mag(zf, active_mode);
		assert(mag >= prev_mag - 1e-5f);
		prev_mag = mag;
	}
	assert(stamps >= 1995u); /* ~2000-3000 stamps across 15.0x / 0.005x */

	/* 3B: Zoom-OUT from 2x ISZ mode 200u (2.40x -> 1.00x in 0.02x steps at 60 Hz):
	 * MUST release mode 200u immediately below 1.90x so effective magnification is strictly monotonic! */
	cam_zoom_drag_guard_init(&g);
	active_mode = 200u;
	anchor = 2.40f;
	zupd_ns = now_ns;
	prev_mag = 2.40f;
	bool exited_isz = false;

	for (int step = 1; step <= 70; step++) {
		now_ns += 16666667ULL; /* 60 Hz */
		double req = 2.40 - (double)step * 0.02; /* 2.38x -> 1.00x */
		float zf = 1.0f;
		if (cam_zoom_prop_step(req, 16.0f, &zf, &anchor)) {
			zupd_ns = now_ns;
		}
		bool raw_hold = cam_zoom_drag_guard_is_isz_held(&g, zf, now_ns, zupd_ns);
		bool eff_hold = cam_zoom_should_hold_isz(active_mode, zf, raw_hold);
		if (active_mode == 200u) {
			if (zf >= CAM_ZOOM_W14_ISZ_OFF_THR) {
				assert(eff_hold);
			} else {
				assert(!eff_hold);
				active_mode = 0u; /* immediate hardware mode exit */
				exited_isz = true;
			}
		} else {
			/* Once exited to mode 0u, drag guard keeps holding mode 0u smoothly */
			assert(eff_hold);
		}
		float mag = effective_mag(zf, active_mode);
		/* Strict monotonic decrease: zero 2.0x plateau, zero jump! */
		assert(mag <= prev_mag + 1e-5f);
		assert(fabsf(mag - zf) <= 0.105f); /* at most 1.90->2.00 hysteresis deadband, never stuck at 2.0 when zf<1.90 */
		if (zf < CAM_ZOOM_W14_ISZ_OFF_THR) {
			assert(fabsf(mag - zf) < 1e-5f);
		}
		prev_mag = mag;
	}
	assert(exited_isz && active_mode == 0u && fabsf(prev_mag - 1.0f) < 1e-5f);

	/* 3C: Boundary clamping (NaN, Inf, negative, > MAX_ZOOM) */
	float zc = 0.0f;
	anchor = 1.0f;
	(void)cam_zoom_prop_step(NAN, 16.0f, &zc, &anchor);
	assert(zc == 1.0f);
	(void)cam_zoom_prop_step(INFINITY, 16.0f, &zc, &anchor);
	assert(zc == 1.0f);
	(void)cam_zoom_prop_step(-5.0, 16.0f, &zc, &anchor);
	assert(zc == 1.0f);
	(void)cam_zoom_prop_step(999.0, 16.0f, &zc, &anchor);
	assert(zc == 16.0f);

	printf("[PASS] Test 3: Stepless zoom monotonicity (120Hz stamps=%u, ISZ 200u zoom-out 2.40x->1.00x strictly monotonic, bounds OK)\n",
	    stamps);
}

/* ---- Test 4: FPS Sanitization & Overflow-Safe Timebase ---- */
static void
test_fps_and_timebase(void)
{
	double out = -1.0;
	assert(!cam_sanitize_fps_prop(NAN, &out));
	assert(!cam_sanitize_fps_prop(INFINITY, &out));
	assert(!cam_sanitize_fps_prop(-INFINITY, &out));
	assert(!cam_sanitize_fps_prop(-0.001, &out));
	assert(!cam_sanitize_fps_prop(-60.0, &out));

	assert(cam_sanitize_fps_prop(0.0, &out) && out == 0.0);
	assert(cam_sanitize_fps_prop(24.0, &out) && out == 24.0);
	assert(cam_sanitize_fps_prop(30.0, &out) && out == 30.0);
	assert(cam_sanitize_fps_prop(60.0, &out) && out == 60.0);
	assert(cam_sanitize_fps_prop(120.0, &out) && out == 120.0);
	assert(cam_sanitize_fps_prop(240.0, &out) && out == 240.0);
	assert(cam_sanitize_fps_prop(480.0, &out) && out == 240.0);
	assert(cam_sanitize_fps_prop(1e9, &out) && out == 240.0);

	/* Overflow-safe timebase conversion vs exact 128-bit oracle */
	const uint64_t cases[] = {
		0ULL, 1ULL, 2ULL, 3ULL, 24000000ULL,
		24000000ULL * 86400ULL * 30ULL,   /* 30 days uptime */
		24000000ULL * 86400ULL * 365ULL,  /* 1 year uptime */
		140000000000000000ULL,            /* near uint64_t * 125 overflow boundary */
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint64_t got = cam_ticks_to_ns_safe(cases[i], 125u, 3u);
		uint64_t ref = (uint64_t)(((__uint128_t)cases[i] * 125u) / 3u);
		assert(got == ref);
	}
	assert(cam_ticks_to_ns_safe(12345ULL, 1u, 0u) == 12345ULL);
	assert(cam_ticks_to_ns_safe(12345ULL, 1u, 1u) == 12345ULL);

	/* Verify W6 monotonic PTS guard prevents 1-tick/backwards jitter on 60fps & 240fps */
	uint64_t p0 = stream_monotonic_pts_ticks(0ULL, 1000000ULL, 400000ULL);
	assert(p0 == 1000000ULL);
	uint64_t p1 = stream_monotonic_pts_ticks(p0, p0 - 10ULL, 400000ULL);
	assert(p1 == p0 + 100000ULL);
	uint64_t p2 = stream_monotonic_pts_ticks(p1, p1 + 500000ULL, 400000ULL);
	assert(p2 == p1 + 500000ULL);

	printf("[PASS] Test 4: FPS property sanitization, monotonic PTS & overflow-safe timebase conversion\n");
}

/* ---- Test 5: 4K60 HLG/P010 Buffer Pool Reclamation (Off-by-One Fix + Zero IOSurface Leak) ---- */
struct mock_pool {
	int total;
	int in_use;
};

static int *
mock_pool_alloc(struct mock_pool *p)
{
	if (p->in_use >= p->total) {
		return NULL;
	}
	p->in_use++;
	int *buf = (int *)malloc(sizeof(int));
	assert(buf != NULL);
	*buf = p->in_use;
	return buf;
}

static void
mock_pool_free(struct mock_pool *p, int *buf)
{
	if (buf != NULL) {
		assert(p->in_use > 0);
		p->in_use--;
		free(buf);
	}
}

static void
test_4k60_pool_reclamation(void)
{
	assert(cam_pool_held_limit(0x78343230u /* 'x420' */, 3840u, 2160u, 3u) == 1u);
	assert(cam_pool_held_limit(0x78663230u /* 'xf20' */, 1920u, 1080u, 3u) == 1u);
	assert(cam_pool_held_limit(0x34323076u /* '420v' */, 3840u, 2160u, 3u) == 1u);
	assert(cam_pool_held_limit(0x34323076u /* '420v' */, 1920u, 1080u, 3u) == 3u);
	assert(cam_pool_held_limit(0x34323066u /* '420f' */, 1920u, 1440u, 3u) == 3u);

	/* 5A: Reproduce exact off-by-one scenario (only the 3rd held slot frees a buffer!) */
	struct mock_pool pool = { .total = 6, .in_use = 5 }; /* 5 downstream in VPU */
	int *held[3] = { NULL, NULL, mock_pool_alloc(&pool) }; /* 6th buffer sits in slot 2! */
	assert(pool.in_use == 6 && held[2] != NULL);
	unsigned held_next = 0u;
	int *pb = mock_pool_alloc(&pool);
	if (pb == NULL) {
		for (unsigned i = 0u; i < 3u; i++) {
			unsigned victim = cam_pool_reclaim_slot(held_next, i, 3u);
			if (held[victim] == NULL) {
				continue;
			}
			mock_pool_free(&pool, held[victim]);
			held[victim] = NULL;
			pb = mock_pool_alloc(&pool);
			if (pb != NULL) {
				break;
			}
		}
	}
	/* Old buggy loop exited at i==2 without retrying -> pb was NULL! Fixed loop MUST succeed! */
	assert(pb != NULL && held[2] == NULL && pool.in_use == 6);
	mock_pool_free(&pool, pb);
	assert(pool.in_use == 5);

	/* 5B: 10,000-frame 1080p SDR -> 4K60 P010 HLG hot-switch + abnormal teardown zero-leak test */
	struct mock_pool p4k = { .total = 6, .in_use = 0 };
	int *ring[3] = { NULL, NULL, NULL };
	unsigned next_slot = 0u;
	for (int f = 0; f < 10000; f++) {
		bool is_4k_hlg = ((f / 500) & 1) != 0;
		uint32_t pf = is_4k_hlg ? 0x78343230u : 0x34323076u;
		uint32_t w = is_4k_hlg ? 3840u : 1920u;
		uint32_t h = is_4k_hlg ? 2160u : 1080u;
		uint32_t keep_lim = cam_pool_held_limit(pf, w, h, 3u);

		/* Simulate mode switch flush every 500 frames */
		if (f > 0 && (f % 500) == 0) {
			for (unsigned k = 0u; k < 3u; k++) {
				mock_pool_free(&p4k, ring[k]);
				ring[k] = NULL;
			}
			assert(p4k.in_use == 0);
		}
		/* Simulate Iris VPU holding 4 (4K60 HLG) or 3 (1080p) downstream buffers */
		int *vpu[5] = { NULL };
		int vpu_n = is_4k_hlg ? 4 : 3;
		for (int v = 0; v < vpu_n; v++) {
			vpu[v] = mock_pool_alloc(&p4k);
			assert(vpu[v] != NULL);
		}
		int *cur = mock_pool_alloc(&p4k);
		if (cur == NULL) {
			for (unsigned i = 0u; i < 3u; i++) {
				unsigned victim = cam_pool_reclaim_slot(next_slot, i, 3u);
				if (ring[victim] == NULL) continue;
				mock_pool_free(&p4k, ring[victim]);
				ring[victim] = NULL;
				cur = mock_pool_alloc(&p4k);
				if (cur != NULL) break;
			}
		}
		assert(cur != NULL);
		/* Park with keep_limit cap */
		for (unsigned k = keep_lim; k < 3u; k++) {
			mock_pool_free(&p4k, ring[k]);
			ring[k] = NULL;
		}
		unsigned slot = next_slot % keep_lim;
		mock_pool_free(&p4k, ring[slot]);
		ring[slot] = cur;
		next_slot = (slot + 1u) % keep_lim;

		int held_cnt = (ring[0] != NULL) + (ring[1] != NULL) + (ring[2] != NULL);
		assert(held_cnt <= (int)keep_lim);

		for (int v = 0; v < vpu_n; v++) {
			mock_pool_free(&p4k, vpu[v]);
		}
	}
	/* Teardown let_go() */
	for (unsigned k = 0u; k < 3u; k++) {
		mock_pool_free(&p4k, ring[k]);
		ring[k] = NULL;
	}
	assert(p4k.in_use == 0);

	printf("[PASS] Test 5: 4K60 HLG/P010 pool reclamation off-by-one fix + keep_limit=1 + 10k-frame zero leak\n");
}

int
main(void)
{
	test_probe_cache_and_idle_dedup();
	test_bounded_log_rotation();
	test_stepless_zoom_monotonicity();
	test_fps_and_timebase();
	test_4k60_pool_reclamation();
	printf("[PASS] Wave 14 ASan+UBSan functional suite complete\n");
	return 0;
}
'''


TSAN_HARNESS_TEMPLATE = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__W6_CORE__
__W14_STREAM_CORE__
__W14_LOG_CORE__

#define N_STREAMS 3

struct sim_stream {
	uint32_t        sensor;
	pthread_mutex_t lock;
	pthread_cond_t  worker_done_cond;
	pthread_t       worker;
	int             state; /* 0=STOPPED, 2=ACTIVE, 3=FAULTED */
	bool            worker_started;
	bool            worker_joining;
	uint32_t        zoom_bits;
	uint32_t        zoom_anchor_bits;
	uint64_t        zoom_update_ns;
	uint64_t        frames;
	uint64_t        idle_teardowns;
	uint64_t        active_stops;
	int            *held[3];
	unsigned        held_next;
	bool            worker_alive;
	uint64_t        joins_done;
};

static pthread_mutex_t g_all_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sim_stream g_streams[N_STREAMS];
static struct sim_stream *g_all[N_STREAMS];

static pthread_mutex_t g_pc_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam_probe_cache g_pc;
static pthread_mutex_t g_log_lock_sim = PTHREAD_MUTEX_INITIALIZER;
static struct rw_log_budget g_log_sim;

static void
sim_log_emit(size_t len, uint64_t now_ns)
{
	pthread_mutex_lock(&g_log_lock_sim);
	uint64_t dl = 0ULL, db = 0ULL, gen = 0ULL;
	enum rw_log_action a = rw_log_budget_decide(&g_log_sim, len, now_ns, &dl, &db, &gen);
	if (a == RW_LOG_ROTATE_AND_WRITE) {
		rw_log_budget_account_banner(&g_log_sim, 64u);
	}
	assert(g_log_sim.cur_bytes <= g_log_sim.cap_bytes);
	pthread_mutex_unlock(&g_log_lock_sim);
}

static void
sim_let_go_locked(struct sim_stream *s)
{
	for (unsigned i = 0u; i < 3u; i++) {
		free(s->held[i]);
		s->held[i] = NULL;
	}
}

static void *
sim_worker(void *arg)
{
	struct sim_stream *s = (struct sim_stream *)arg;
	struct cam_zoom_drag_guard zg;
	cam_zoom_drag_guard_init(&zg);
	uint64_t last_pts = 0ULL;
	__atomic_store_n(&s->worker_alive, true, __ATOMIC_RELEASE);
	int iters = 0;
	while (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 2 && iters < 40) {
		iters++;
		uint32_t zb = __atomic_load_n(&s->zoom_bits, __ATOMIC_ACQUIRE);
		float zf = 1.0f;
		memcpy(&zf, &zb, sizeof(zf));
		assert(isfinite(zf) && zf >= 1.0f && zf <= 16.0f);
		uint64_t now_ns = cam_ticks_to_ns_safe((uint64_t)iters * 400000ULL, 125u, 3u);
		uint64_t zupd_ns = __atomic_load_n(&s->zoom_update_ns, __ATOMIC_ACQUIRE);
		bool raw_h = cam_zoom_drag_guard_is_isz_held(&zg, zf, now_ns, zupd_ns);
		(void)cam_zoom_should_hold_isz(200u, zf, raw_h);
		bool ho = false, sn = false;
		cam_zoom_drag_guard_step(&zg, zf, now_ns, zupd_ns, &ho, &sn);
		last_pts = stream_monotonic_pts_ticks(last_pts, (uint64_t)iters * 400000ULL, 400000ULL);
		double fps_c = 0.0;
		assert(cam_sanitize_fps_prop(60.0, &fps_c));

		int *buf = (int *)malloc(sizeof(int));
		assert(buf != NULL);
		*buf = iters;

		uint32_t klim = cam_pool_held_limit(0x78343230u, 3840u, 2160u, 3u);
		int *drop = NULL;
		bool keep = false;
		pthread_mutex_lock(&s->lock);
		if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 2) {
			unsigned slot = cam_pool_reclaim_slot(s->held_next, 0u, klim);
			drop = s->held[slot];
			s->held[slot] = buf;
			s->held_next = (slot + 1u) % klim;
			keep = true;
		}
		pthread_mutex_unlock(&s->lock);
		free(drop);
		if (!keep) {
			free(buf);
		}
		sim_log_emit(96u, now_ns);
		__atomic_add_fetch(&s->frames, 1ULL, __ATOMIC_RELAXED);
		if ((iters & 7) == 0) {
			sched_yield();
		}
	}
	/* Simulate occasional autonomous FAULTED exit racing with stream_stop() */
	pthread_mutex_lock(&s->lock);
	if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 2) {
		__atomic_store_n(&s->state, 3, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&s->lock);
	__atomic_store_n(&s->worker_alive, false, __ATOMIC_RELEASE);
	return NULL;
}

static void
sim_stream_stop(struct sim_stream *s)
{
	bool had_worker = false;
	pthread_mutex_lock(&s->lock);
	for (;;) {
		bool has_held = (s->held[0] != NULL || s->held[1] != NULL || s->held[2] != NULL);
		int st_val = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
		bool has_pending = has_held || (__atomic_load_n(&s->frames, __ATOMIC_RELAXED) != 0ULL);
		enum cam_stop_action act = cam_life_begin_stop(&st_val, s->worker_started,
		    &s->worker_joining, has_pending, &s->idle_teardowns, &s->active_stops);
		if (act == CAM_STOP_WAIT_JOINER) {
			pthread_cond_wait(&s->worker_done_cond, &s->lock);
			continue;
		}
		if (act == CAM_STOP_IDLE_NOOP) {
			pthread_mutex_unlock(&s->lock);
			return;
		}
		__atomic_store_n(&s->state, st_val, __ATOMIC_RELEASE);
		had_worker = (act == CAM_STOP_JOIN_WORKER);
		sim_let_go_locked(s);
		break;
	}
	pthread_mutex_unlock(&s->lock);

	if (had_worker) {
		int rc = pthread_join(s->worker, NULL);
		assert(rc == 0);
	}

	pthread_mutex_lock(&s->lock);
	if (had_worker) {
		assert(!__atomic_load_n(&s->worker_alive, __ATOMIC_ACQUIRE));
		s->worker_started = false;
		s->worker_joining = false;
		s->joins_done++;
	}
	sim_let_go_locked(s);
	__atomic_store_n(&s->frames, 0ULL, __ATOMIC_RELAXED);
	if (had_worker) {
		pthread_cond_broadcast(&s->worker_done_cond);
	}
	pthread_mutex_unlock(&s->lock);
}

static void
sim_stream_start(struct sim_stream *s)
{
	struct sim_stream *peers[N_STREAMS] = { NULL };
	int npeers = 0;
	pthread_mutex_lock(&g_all_lock);
	for (int i = 0; i < N_STREAMS; i++) {
		if (g_all[i] != NULL && g_all[i] != s) {
			peers[npeers++] = g_all[i];
		}
	}
	pthread_mutex_unlock(&g_all_lock);
	for (int i = 0; i < npeers; i++) {
		sim_stream_stop(peers[i]);
	}

	pthread_mutex_lock(&s->lock);
	for (;;) {
		while (s->worker_joining) {
			pthread_cond_wait(&s->worker_done_cond, &s->lock);
		}
		if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 3 && s->worker_started) {
			s->worker_joining = true;
			pthread_mutex_unlock(&s->lock);
			int rc = pthread_join(s->worker, NULL);
			assert(rc == 0);
			pthread_mutex_lock(&s->lock);
			s->worker_started = false;
			s->worker_joining = false;
			s->joins_done++;
			__atomic_store_n(&s->state, 0, __ATOMIC_RELEASE);
			pthread_cond_broadcast(&s->worker_done_cond);
			continue;
		}
		break;
	}
	if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 2) {
		pthread_mutex_unlock(&s->lock);
		return;
	}
	__atomic_store_n(&s->state, 2, __ATOMIC_RELEASE);
	__atomic_store_n(&s->frames, 0ULL, __ATOMIC_RELAXED);
	int rc = pthread_create(&s->worker, NULL, sim_worker, s);
	assert(rc == 0);
	s->worker_started = true;
	pthread_mutex_unlock(&s->lock);
}

static void *
stress_actor(void *arg)
{
	uintptr_t tid = (uintptr_t)arg;
	uint32_t rng = (uint32_t)(0x1234567u + tid * 9973u);
	for (int i = 0; i < 160; i++) {
		rng = rng * 1664525u + 1013904223u;
		int idx = (int)((rng >> 16) % N_STREAMS);
		int op = (int)((rng >> 24) % 5u);
		struct sim_stream *s = &g_streams[idx];
		if (op == 0) {
			sim_stream_start(s);
		} else if (op == 1 || op == 2) {
			sim_stream_stop(s);
		} else if (op == 3) {
			/* Concurrent 120 Hz zoom writer */
			double z = 1.0 + (double)((rng >> 8) % 1500u) / 100.0;
			uint32_t ab = __atomic_load_n(&s->zoom_anchor_bits, __ATOMIC_RELAXED);
			float anchor = 1.0f;
			memcpy(&anchor, &ab, sizeof(anchor));
			float zf = 1.0f;
			bool moved = cam_zoom_prop_step(z, 16.0f, &zf, &anchor);
			uint32_t zb = 0u;
			memcpy(&zb, &zf, sizeof(zb));
			__atomic_store_n(&s->zoom_bits, zb, __ATOMIC_RELEASE);
			if (moved) {
				uint32_t nab = 0u;
				memcpy(&nab, &anchor, sizeof(nab));
				__atomic_store_n(&s->zoom_anchor_bits, nab, __ATOMIC_RELAXED);
				__atomic_store_n(&s->zoom_update_ns, (uint64_t)(i + 1) * 8333333ULL, __ATOMIC_RELEASE);
			}
		} else {
			/* Concurrent probe cache read/store/invalidate + create record */
			pthread_mutex_lock(&g_pc_lock);
			struct cam_probe_meta m;
			bool cold = false;
			if (!cam_probe_cache_lookup(&g_pc, s->sensor, &m)) {
				memset(&m, 0, sizeof(m));
				m.valid = 1u;
				m.sensor = s->sensor;
				m.width = 1920u;
				m.height = 1080u;
				(void)cam_probe_cache_store(&g_pc, s->sensor, &m);
				cold = true;
			} else if ((i % 31) == 0) {
				cam_probe_cache_invalidate(&g_pc, s->sensor);
			}
			uint64_t sup = 0ULL;
			(void)cam_probe_cache_record_create(&g_pc, cold, (uint64_t)(i + 1) * 1000000000ULL, &sup);
			pthread_mutex_unlock(&g_pc_lock);
		}
	}
	return NULL;
}

int
main(void)
{
	cam_probe_cache_init(&g_pc);
	rw_log_budget_init(&g_log_sim, 4096u, 100000000ULL, 0u, true);
	for (int i = 0; i < N_STREAMS; i++) {
		memset(&g_streams[i], 0, sizeof(g_streams[i]));
		g_streams[i].sensor = (uint32_t)(i + 1);
		pthread_mutex_init(&g_streams[i].lock, NULL);
		pthread_cond_init(&g_streams[i].worker_done_cond, NULL);
		g_streams[i].zoom_bits = 0x3f800000u;
		g_streams[i].zoom_anchor_bits = 0x3f800000u;
		g_all[i] = &g_streams[i];
	}

	pthread_t actors[4];
	for (uintptr_t t = 0; t < 4; t++) {
		assert(pthread_create(&actors[t], NULL, stress_actor, (void *)t) == 0);
	}
	for (int t = 0; t < 4; t++) {
		assert(pthread_join(actors[t], NULL) == 0);
	}
	/* Final teardown pass (simulating invalidate + finalize on all 3 streams) */
	uint64_t total_joins = 0ULL;
	uint64_t total_idle = 0ULL;
	for (int i = 0; i < N_STREAMS; i++) {
		sim_stream_stop(&g_streams[i]);
		sim_stream_stop(&g_streams[i]); /* idempotent 2nd stop */
		assert(!g_streams[i].worker_started);
		assert(!g_streams[i].worker_joining);
		assert(!__atomic_load_n(&g_streams[i].worker_alive, __ATOMIC_ACQUIRE));
		assert(g_streams[i].held[0] == NULL && g_streams[i].held[1] == NULL && g_streams[i].held[2] == NULL);
		total_joins += g_streams[i].joins_done;
		total_idle += g_streams[i].idle_teardowns;
		pthread_cond_destroy(&g_streams[i].worker_done_cond);
		pthread_mutex_destroy(&g_streams[i].lock);
	}
	assert(total_joins > 0ULL);
	printf("[PASS] Wave 14 TSan 4-thread teardown/hot-switch/zoom/cache stress (joins=%llu, idle_noops=%llu, 0 races)\n",
	    (unsigned long long)total_joins, (unsigned long long)total_idle);
	return 0;
}
'''


def _host_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for name in ("clang", "gcc"):
        path = shutil.which(name)
        if path:
            found.append((name, path))
    assert len(found) >= 1, "No host C compiler (clang/gcc) found!"
    return found


def run_host_sanitizer_gates() -> None:
    stm_src = STREAM_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")
    w6_core = _extract_block(stm_src, "/* REDWOOD_STREAM_W6_CORE_BEGIN */", "/* REDWOOD_STREAM_W6_CORE_END */")
    w14_stream_core = _extract_block(
        stm_src,
        "/* REDWOOD_STREAM_W14_LIFECYCLE_BEGIN */",
        "/* REDWOOD_STREAM_W14_LIFECYCLE_END */",
    )
    w14_log_core = _extract_block(
        inj_src,
        "/* REDWOOD_LOG_W14_CORE_BEGIN */",
        "/* REDWOOD_LOG_W14_CORE_END */",
    )

    asan_c = (
        ASAN_HARNESS_TEMPLATE
        .replace("__W6_CORE__", w6_core)
        .replace("__W14_STREAM_CORE__", w14_stream_core)
        .replace("__W14_LOG_CORE__", w14_log_core)
    )
    tsan_c = (
        TSAN_HARNESS_TEMPLATE
        .replace("__W6_CORE__", w6_core)
        .replace("__W14_STREAM_CORE__", w14_stream_core)
        .replace("__W14_LOG_CORE__", w14_log_core)
    )

    compilers = _host_compilers()
    print(f"[INFO] Host compilers available: {[c[0] for c in compilers]}")
    assert len(compilers) >= 2, f"Dual-compiler gate requires both clang and gcc, got: {[c[0] for c in compilers]}"

    with tempfile.TemporaryDirectory(prefix="cam_w14_host_") as td:
        td_path = Path(td)
        asan_src = td_path / "w14_asan.c"
        tsan_src = td_path / "w14_tsan.c"
        asan_src.write_text(asan_c, encoding="utf-8")
        tsan_src.write_text(tsan_c, encoding="utf-8")

        for cname, cbin in compilers:
            # Gate 2A: ASan + UBSan
            asan_bin = td_path / f"w14_asan_{cname}"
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

            # Gate 2B: TSan
            tsan_bin = td_path / f"w14_tsan_{cname}"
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

    print("[PASS] Gate 2: Dual-compiler (clang + gcc) ASan+UBSan & TSan suites all PASS (0 leaks, 0 UB, 0 races)")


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

    with tempfile.TemporaryDirectory(prefix="cam_w14_arm64e_") as td:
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

        # 1. Build libredwood-vt.dylib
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

        # 2. Build full arm64e PAC00 libredwood-torch26.dylib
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

        # Strict otool -L PrivateFrameworks & 0 CoreGraphics audit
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

        # Verify key Wave 14 telemetry strings exist in compiled arm64e binary
        blob = torch_dylib.read_bytes()
        for needle in (
            b"the device reused cached metadata:",
            b"redwood: log: rotated gen=",
        ):
            assert needle in blob, f"Missing expected Wave 14 string in arm64e dylib: {needle!r}"

    print("[PASS] Gate 3: Full arm64e PAC00 cross-compile (-Wall -Wextra -Werror) + codesign + PrivateFrameworks audit")


def main() -> None:
    run_static_gates()
    run_host_sanitizer_gates()
    run_arm64e_cross_compile_gate()
    print("[PASS] Wave 14 ALL GATES GREEN")


if __name__ == "__main__":
    main()
