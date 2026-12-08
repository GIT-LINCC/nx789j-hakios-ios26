#!/usr/bin/env python3
"""
NX789J Wave 19 Multi-Cam / OIS / GDSC / cameracaptured Startup Log & Switch Hygiene Host Suite.

Covers (strictly obeying docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md Stock-First rules):
  Gate 1: Static hygiene & cross-file architectural invariants:
          - Pure LF (CR=0), UTF-8, 0 forbidden tokens across all Wave 19 touched files
          - Zero unhandled gaps between stream_props[] / device_props[] in userland/camera_device.c
            and stream_{copy,set}_property / device_{copy,set}_property (eliminates
            `MultipleOutputSupportEnabled (not used)` and 16 sibling startup log floods)
          - AEMeteringMode default getter type alignment (`number_i(0)` matches `"Number"`)
          - CFRelease lifecycle audit in stream_finalize() for roi_camera_controls & ae_metering_mode
          - Multi-cam / mode-switch / capture-recovery reopen OIS + EIS + AE/AWB reset & OIS pre-queue
            in userland/camera_device_stream.inc
          - CAMIOC_STOP & idle same-sensor REDWOOD_CAMERA_SENSOR state flush + non-latching EEPROM
            probe on transient I2C NACK (0 fabricated calibration data) in hakios_dada_camera.c
          - test_cam_gdsc_host.py SM8750 MM1 enable_mask=BIT(0) (0u, 1u) BCM vote contract
  Gate 2: Dual-compiler (clang + gcc) -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan AND TSan
          compiling REAL extracted `REDWOOD_CAM_PROP_POLICY_BEGIN..END` (camera_device.c) and
          `REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN..END` (camera_device_stream.inc):
          - 2A: All 15 advertised stream state props + 2 device state props classify cleanly;
                NULL / empty / unknown Apple keys remain CAM_PROP_UNKNOWN (diagnostic retention)
          - 2B: cam_should_log_format_change() cold-boot enumeration suppression vs active-stream logging
          - 2C: Multi-cam switch (s1 STILL -> s1 MOVIE -> s2 UW -> s3 Front -> reopen -> s1 STILL),
                3-frame OIS settle, 1.0 s write-fault backoff, and AV drift / zoom smoother boundaries
          - 2D: 4-thread TSan stress across property classification, format gating, OIS trackers,
                and shared atomic global_floor_ns monotonic advance (0 data races, 0 leaks)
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
CAM_DEV_C = ROOT / "userland/camera_device.c"
CAM_STREAM_INC = ROOT / "userland/camera_device_stream.inc"
GDSC_TEST = ROOT / "scripts/kernel/test_cam_gdsc_host.py"
OIS_TEST = ROOT / "scripts/kernel/test_cam_ois_host.py"


def extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def gate1_static_and_contracts() -> tuple[str, str]:
    print("=== Gate 1: Wave 19 Static Hygiene, Property Coverage & Switch/EEPROM Contracts ===")
    forbidden = "anni" + "bale"
    for p in (CAM_C, CAM_DEV_C, CAM_STREAM_INC, GDSC_TEST, OIS_TEST, Path(__file__)):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    dev_txt = CAM_DEV_C.read_text(encoding="utf-8")
    stream_txt = CAM_STREAM_INC.read_text(encoding="utf-8")
    cam_txt = CAM_C.read_text(encoding="utf-8")
    gdsc_txt = GDSC_TEST.read_text(encoding="utf-8")

    # 1. Zero unhandled gaps between advertised stream_props[] / device_props[] and handlers
    def parse_props(tbl_name: str) -> list[tuple[str, str, str]]:
        m = re.search(rf"{tbl_name}\[\]\s*=\s*\{{(.*?)\n\}}\s*[,;]", dev_txt, re.S)
        assert m, f"Missing {tbl_name}[] table in camera_device.c"
        return re.findall(r'\{\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)"\s*\}', m.group(1))

    stream_props = parse_props("stream_props")
    device_props = parse_props("device_props")
    assert len(stream_props) >= 50 and len(device_props) >= 6, (
        f"Unexpected prop counts: stream={len(stream_props)}, device={len(device_props)}"
    )

    prop_policy = extract_block(dev_txt, "/* REDWOOD_CAM_PROP_POLICY_BEGIN */", "/* REDWOOD_CAM_PROP_POLICY_END */")
    s_copy_start = dev_txt.index("stream_copy_property(")
    s_set_start = dev_txt.index("stream_set_property(", s_copy_start)
    s_set_end = dev_txt.index("stream_ensure_torch_fd(", s_set_start)
    s_copy = dev_txt[s_copy_start:s_set_start]
    s_set = dev_txt[s_set_start:s_set_end]
    d_copy_start = dev_txt.index("device_copy_property(")
    d_set_start = dev_txt.index("device_set_property(", d_copy_start)
    d_copy = dev_txt[d_copy_start:d_set_start]
    d_set = dev_txt[d_set_start:]

    for name, _typ, acc in stream_props:
        if acc in ("ReadOnly", "ReadWrite"):
            assert f'"{name}"' in s_copy, f"Unhandled stream getter for advertised property: {name}"
        if acc in ("ReadWrite", "WriteOnly"):
            assert (f'"{name}"' in s_set) or (f'"{name}"' in prop_policy), (
                f"Unhandled stream setter for advertised property: {name}"
            )
    for name, _typ, acc in device_props:
        if acc in ("ReadOnly", "ReadWrite"):
            assert f'"{name}"' in d_copy, f"Unhandled device getter for advertised property: {name}"
        if acc in ("ReadWrite", "WriteOnly"):
            assert (f'"{name}"' in d_set) or (f'"{name}"' in prop_policy), (
                f"Unhandled device setter for advertised property: {name}"
            )

    # AEMeteringMode declared as Number -> default getter must return number_i(0), not a CFString
    assert "s->ae_metering_mode != NULL ? CFRetain(s->ae_metering_mode) : number_i(0);" in s_copy
    assert "cam_should_log_format_change(st, prev, (int)i)" in s_set

    # 2. CFRelease lifecycle & OIS/EIS/AE reopen hygiene in camera_device_stream.inc
    fin_slice = stream_txt[stream_txt.index("stream_finalize(") : stream_txt.index("stream_create(")]
    for tok in (
        "CFRelease(s->roi_camera_controls);",
        "CFRelease(s->ae_metering_mode);",
    ):
        assert tok in fin_slice, f"Missing CFRelease cleanup in stream_finalize(): {tok}"

    create_slice = stream_txt[stream_txt.index("stream_create(") :]
    for tok in (
        "s->multiple_output_support = true;",
        "s->chroma_nr_enabled = true;",
        "s->temporal_nr_enabled = true;",
    ):
        assert tok in create_slice, f"Missing default init in stream_create(): {tok}"

    # 3 reset sites for s->ois_live_state / s->ois_settled (mode-switch, reopen, worker exit)
    ois_reset_cnt = stream_txt.count("__atomic_store_n(&s->ois_live_state, CAM_OIS_STAT_OFF, __ATOMIC_RELEASE);")
    ois_settle_cnt = stream_txt.count("__atomic_store_n(&s->ois_settled, false, __ATOMIC_RELEASE);")
    assert ois_reset_cnt >= 3, f"Expected >=3 ois_live_state resets (switch/reopen/exit), got {ois_reset_cnt}"
    assert ois_settle_cnt >= 3, f"Expected >=3 ois_settled resets (switch/reopen/exit), got {ois_settle_cnt}"

    reopen_idx = stream_txt.index("if (rec == CAM_CAP_REC_REOPEN_STREAM)")
    reopen_end = stream_txt.index("continue;", reopen_idx)
    reopen_block = stream_txt[reopen_idx:reopen_end]
    for tok in (
        "isp.ae_wait = 0;",
        "isp.ae_steps = 0;",
        "isp.awb_frames = 0;",
        "cam_ois_tracker_init(&ois_trk);",
        "REDWOOD_CAMERA_OIS_MODE",
        "cam_video_hdr_eis_tracker_init(&hdr_eis_trk);",
    ):
        assert tok in reopen_block, f"Missing reopen hygiene token: {tok}"

    # 3. Kernel CAMIOC_STOP, idle REDWOOD_CAMERA_SENSOR reset, EEPROM non-latch-on-NACK & GDSC MM1 fix
    stop_idx = cam_txt.index('nx_live_stop_locked("ioctl-stop");')
    stop_win = cam_txt[stop_idx : stop_idx + 260]
    assert "nx_live_reset_sensor_defaults_locked(nx_live_spec_for(nx_live_active_sensor), true);" in stop_win

    sens_idx = cam_txt.index("case REDWOOD_CAMERA_SENSOR:")
    sens_win = cam_txt[sens_idx : sens_idx + 1200]
    assert "else if (!nx_live_streaming)" in sens_win
    assert "nx_live_reset_sensor_defaults_locked(nx_live_spec_for(cmd.a), true);" in sens_win

    # EEPROM head-read NACK must NOT permanently latch nx_live_eeprom_probed = true (zero fabrication!)
    eep1_idx = cam_txt.index("nx_live_eeprom_probe_locked(void)")
    eep2_idx = cam_txt.index("nx_live_eeprom_probe_secondary_locked(", eep1_idx)
    eep1_body = cam_txt[eep1_idx:eep2_idx]
    eep2_body = cam_txt[eep2_idx : eep2_idx + 2400]
    assert "nx_live_eeprom_probed = true;" in eep1_body
    assert eep1_body.index("if (!head_ok)") < eep1_body.index("nx_live_eeprom_probed = true;"), (
        "s1 EEPROM probe must not latch nx_live_eeprom_probed=true before head read succeeds!"
    )
    assert "nx_live_eeprom_probed_sensor[sensor] = true;" in eep2_body
    assert eep2_body.index("if (!head_ok)") < eep2_body.index("nx_live_eeprom_probed_sensor[sensor] = true;"), (
        "secondary EEPROM probe must not latch nx_live_eeprom_probed_sensor=true before head read succeeds!"
    )

    # GDSC host test SM8750 MM1 vote check (vx=0, vy=1)
    assert "vx != 0u || vy != 0u" in gdsc_txt, "test_cam_gdsc_host.py missing MM1 vy=1 vote recognition"
    assert "assert(vx == 0u && vy <= 1u);" in gdsc_txt
    assert "assert(!g_hw.mm1_vote_active);" in gdsc_txt

    w16_core = extract_block(
        stream_txt,
        "/* REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN */",
        "/* REDWOOD_STREAM_W16_VIDEO_CORE_END */",
    )
    print(
        f"  [PASS] Gate 1: {len(stream_props)} stream_props + {len(device_props)} device_props 100% covered, "
        "CFRelease/reopen/CAMIOC_STOP/EEPROM/GDSC contracts PASS"
    )
    return prop_policy, w16_core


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
test_2a_property_classification_policy(void)
{
	const char *bool_props[] = {
		"MultipleOutputSupportEnabled",
		"DeferAdditionOfAttachments",
		"FaceDetectionEnabled",
		"ChromaNoiseReductionEnabled",
		"TemporalNoiseReductionEnabled",
		"LimitAERange",
	};
	for (size_t i = 0; i < sizeof(bool_props) / sizeof(bool_props[0]); i++) {
		assert(cam_classify_stream_state_prop(bool_props[i]) == CAM_PROP_STREAM_BOOL_STATE);
	}

	const char *num_props[] = {
		"MemoryPoolID",
		"AEMaxGain",
		"AEMinGain",
		"MaxIntegrationTime",
		"MaxFrameCoalescingDuration",
	};
	for (size_t i = 0; i < sizeof(num_props) / sizeof(num_props[0]); i++) {
		assert(cam_classify_stream_state_prop(num_props[i]) == CAM_PROP_STREAM_NUM_STATE);
	}

	assert(cam_classify_stream_state_prop("RegionOfInterestForCameraControls") == CAM_PROP_STREAM_OBJ_STATE);
	assert(cam_classify_stream_state_prop("AEMeteringMode") == CAM_PROP_STREAM_OBJ_STATE);
	assert(cam_classify_stream_state_prop("TimeMachineSuspendNow") == CAM_PROP_STREAM_TM_CTRL);
	assert(cam_classify_stream_state_prop("TimeMachineResumeNow") == CAM_PROP_STREAM_TM_CTRL);

	assert(cam_classify_device_state_prop("ClientIsActive") == CAM_PROP_DEVICE_STATE);
	assert(cam_classify_device_state_prop("MemoryPoolID") == CAM_PROP_DEVICE_STATE);

	/* Unknown / NULL / empty keys MUST still report CAM_PROP_UNKNOWN so diagnostics stay intact */
	assert(cam_classify_stream_state_prop(NULL) == CAM_PROP_UNKNOWN);
	assert(cam_classify_stream_state_prop("") == CAM_PROP_UNKNOWN);
	assert(cam_classify_stream_state_prop("AppleFutureMysteryKey2027") == CAM_PROP_UNKNOWN);
	assert(cam_classify_stream_state_prop("ClientIsActive") == CAM_PROP_UNKNOWN);
	assert(cam_classify_device_state_prop(NULL) == CAM_PROP_UNKNOWN);
	assert(cam_classify_device_state_prop("") == CAM_PROP_UNKNOWN);
	assert(cam_classify_device_state_prop("MultipleOutputSupportEnabled") == CAM_PROP_UNKNOWN);
	printf("  [C-PASS] 2A: All 15 stream + 2 device advertised state properties classified; unknown diagnostics preserved\n");
}

static void
test_2b_cold_boot_format_log_gating(void)
{
	/* Cold boot (CAM_STREAM_STOPPED == 0) & faulted (3): suppress format probe chatter */
	for (int f = 0; f <= 12; f++) {
		assert(!cam_should_log_format_change(0, -1, f));
		assert(!cam_should_log_format_change(0, f, f + 1));
		assert(!cam_should_log_format_change(3, 0, f));
		assert(!cam_should_log_format_change(1, 0, f));
	}
	/* Active streaming (CAM_STREAM_ACTIVE == 2): log genuine format transitions, skip no-op repeats */
	assert(cam_should_log_format_change(2, 0, 2));
	assert(cam_should_log_format_change(2, 2, 0));
	assert(!cam_should_log_format_change(2, 2, 2));
	printf("  [C-PASS] 2B: Cold-boot format enumeration suppressed; runtime active format change logged\n");
}

static void
test_2c_multicam_switch_reopen_ois_and_av_bounds(void)
{
	struct cam_ois_tracker trk;
	cam_ois_tracker_init(&trk);

	bool need = false;
	uint32_t cmd = 99u;
	uint64_t t = 1000000000ULL;

	/* 1. Main s1 photo start -> pre-queue STILL (0) -> 3-frame settle */
	cam_ois_tracker_plan(&trk, 1u, false, false, t, &need, &cmd);
	assert(need && cmd == 0u);
	cam_ois_tracker_on_write_result(&trk, cmd, true, t);
	uint32_t st = 0u;
	bool settled = false;
	for (int f = 0; f < 3; f++) {
		cam_ois_tracker_on_frame(&trk, &st, &settled);
		assert(st == CAM_OIS_STAT_STILL);
		assert(settled == (f == 2));
	}

	/* 2. Video record start on s1 -> transitions cleanly STILL -> MOVIE (1) */
	t += 100000000ULL;
	cam_ois_tracker_plan(&trk, 1u, true, false, t, &need, &cmd);
	assert(need && cmd == 1u);
	cam_ois_tracker_on_write_result(&trk, cmd, true, t);
	cam_ois_tracker_on_frame(&trk, &st, &settled);
	assert(st == CAM_OIS_STAT_MOVIE && !settled);

	/* 3. Switch to UW (s2) / Front (s3) -> NEVER sends DW9784 OIS ioctls */
	cam_ois_tracker_plan(&trk, 2u, true, false, t, &need, &cmd);
	assert(!need);
	cam_ois_tracker_plan(&trk, 3u, false, false, t, &need, &cmd);
	assert(!need);

	/* 4. Capture recovery reopen -> re-init tracker, pre-queue MOVIE, simulate fault backoff & recovery */
	cam_ois_tracker_init(&trk);
	cam_ois_tracker_plan(&trk, 1u, true, false, t, &need, &cmd);
	assert(need && cmd == 1u);
	cam_ois_tracker_on_write_result(&trk, cmd, false, t);
	assert(trk.live_stat == CAM_OIS_STAT_OFF && trk.write_fail == 1u);

	/* Inside 1.0 s cooldown -> zero ioctl storm */
	cam_ois_tracker_plan(&trk, 1u, true, false, t + 500000000ULL, &need, &cmd);
	assert(!need);

	/* Past 1.0 s cooldown -> retries and locks MOVIE cleanly */
	t += CAM_OIS_RETRY_COOLDOWN_NS + 1000ULL;
	cam_ois_tracker_plan(&trk, 1u, true, false, t, &need, &cmd);
	assert(need && cmd == 1u);
	cam_ois_tracker_on_write_result(&trk, cmd, true, t);
	for (int f = 0; f < 3; f++) {
		cam_ois_tracker_on_frame(&trk, &st, &settled);
	}
	assert(st == CAM_OIS_STAT_MOVIE && settled);

	/* 5. Pool backpressure, wall-tick sanitizer, zoom smoother & AV drift guard edge safety */
	struct cam_pool_bp_ctrl bp;
	cam_pool_bp_init(&bp);
	assert(cam_pool_bp_keep_limit(&bp, 0x78343230u /* 'x420' P010 */, 3840u, 2160u, 60u, 3u) == 1u);
	assert(cam_pool_bp_keep_limit(&bp, 0x34323066u /* NV12 */, 1920u, 1080u, 30u, 3u) == 3u);
	cam_pool_bp_record(&bp, false, false);
	assert(bp.refusals == 1ULL && cam_pool_bp_keep_limit(&bp, 0x34323066u, 1920u, 1080u, 30u, 3u) == 0u);
	cam_pool_bp_record(&bp, true, false);

	bool san = false;
	assert(cam_pts_sanitize_wall_ticks(0ULL, 1000000ULL, 50000ULL, 50000ULL, &san) == 1000000ULL && san);
	assert(cam_pts_sanitize_wall_ticks(990000ULL, 1000000ULL, 50000ULL, 50000ULL, &san) == 990000ULL && !san);

	struct cam_zoom_smoother zs;
	cam_zoom_smoother_init(&zs);
	float z0 = cam_zoom_smoother_step(&zs, NAN, 16.0f, 100000000ULL, true);
	assert(isfinite(z0) && z0 == 1.0f);
	float z1 = cam_zoom_smoother_step(&zs, 8.0f, 16.0f, 116666667ULL, true);
	assert(isfinite(z1) && z1 > 1.0f && z1 < 8.0f && zs.ramp_frames == 1ULL);

	struct cam_av_drift_guard dg;
	cam_av_drift_guard_init(&dg, 2000000LL);
	uint64_t gfloor = 0ULL;
	bool clamped = false;
	uint64_t p0 = cam_av_drift_guard_step(&dg, 0ULL, &gfloor, 1000000000ULL, 1010000000ULL, 16666667ULL, &clamped);
	assert(clamped && p0 == 1002000000ULL && gfloor == p0);
	uint64_t p1 = cam_av_drift_guard_step(&dg, p0, &gfloor, 1016666667ULL, 1000000000ULL, 16666667ULL, &clamped);
	assert(clamped && p1 > p0 && (p1 - 1016666667ULL <= 2000000ULL || 1016666667ULL - p1 <= 2000000ULL));

	printf("  [C-PASS] 2C: Multi-cam s1/s2/s3 OIS lifecycle + reopen backoff + AV drift/zoom boundary guards verified\n");
}

static uint64_t g_shared_floor_ns = 0ULL;

static void *
tsan_w19_worker(void *arg)
{
	uint32_t tid = *(const uint32_t *)arg;
	struct cam_ois_tracker trk;
	struct cam_av_drift_guard dg;
	cam_ois_tracker_init(&trk);
	cam_av_drift_guard_init(&dg, 2000000LL);
	uint64_t last_pts = 0ULL;

	for (uint32_t i = 0u; i < 4000u; i++) {
		assert(cam_classify_stream_state_prop("MultipleOutputSupportEnabled") == CAM_PROP_STREAM_BOOL_STATE);
		assert(cam_classify_device_state_prop("ClientIsActive") == CAM_PROP_DEVICE_STATE);
		assert(!cam_should_log_format_change(0, 0, (int)(i & 7u)));
		assert(cam_should_log_format_change(2, 0, 1));

		bool need = false;
		uint32_t cmd = 0u;
		uint64_t t = 1000000000ULL + (uint64_t)i * 16666667ULL + (uint64_t)tid * 100000ULL;
		cam_ois_tracker_plan(&trk, (i & 3u) == 0u ? 2u : 1u, (i & 1u) != 0u, false, t, &need, &cmd);
		if (need) {
			cam_ois_tracker_on_write_result(&trk, cmd, (i & 31u) != 0u, t);
		}
		uint32_t st = 0u;
		bool settled = false;
		cam_ois_tracker_on_frame(&trk, &st, &settled);
		assert(st <= CAM_OIS_STAT_MOVIE);

		bool clamped = false;
		uint64_t pts = cam_av_drift_guard_step(&dg, last_pts, &g_shared_floor_ns, t, t + 500000ULL,
		    16666667ULL, &clamped);
		assert(pts > last_pts);
		last_pts = pts;
	}
	return NULL;
}

static void
test_2d_tsan_4thread_stress(void)
{
	__atomic_store_n(&g_shared_floor_ns, 0ULL, __ATOMIC_RELEASE);
	pthread_t th[4];
	uint32_t ids[4] = { 0u, 1u, 2u, 3u };
	for (int i = 0; i < 4; i++) {
		assert(pthread_create(&th[i], NULL, tsan_w19_worker, &ids[i]) == 0);
	}
	for (int i = 0; i < 4; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	assert(__atomic_load_n(&g_shared_floor_ns, __ATOMIC_ACQUIRE) > 1000000000ULL);
	printf("  [C-PASS] 2D: 4-thread TSan concurrency stress (0 data races, monotonic floor verified)\n");
}

int
main(void)
{
	test_2a_property_classification_policy();
	test_2b_cold_boot_format_log_gating();
	test_2c_multicam_switch_reopen_ois_and_av_bounds();
	test_2d_tsan_4thread_stress();
	printf("GATE2_CAM_MULTICAM_W19_ALL_PASS\n");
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


def gate2_dual_compiler_sanitizers(prop_policy: str, w16_core: str) -> None:
    compilers = find_compilers()
    print(f"=== Gate 2: Dual-Compiler ASan+LSan+UBSan & TSan ({', '.join(Path(c).name for c in compilers)}) ===")
    asan_env = os.environ.copy()
    asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    tsan_env = os.environ.copy()
    tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    with tempfile.TemporaryDirectory(prefix="cam_w19_host_") as td:
        tdir = Path(td)
        src_c = tdir / "test_cam_multicam_w19.c"
        src_c.write_text(
            C_HARNESS_HEAD + "\n" + prop_policy + "\n" + w16_core + "\n" + C_HARNESS_TAIL,
            encoding="utf-8",
            newline="\n",
        )

        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            bin_asan = tdir / f"w19_asan_{idx}"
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
            assert res.returncode == 0 and "GATE2_CAM_MULTICAM_W19_ALL_PASS" in res.stdout, (
                f"[{tag} ASan+UBSan] rc={res.returncode}\n{res.stdout}\n{res.stderr}"
            )
            print(f"  [{tag} ASan+UBSan]")
            for ln in res.stdout.strip().splitlines():
                print(f"    {ln}")

            bin_tsan = tdir / f"w19_tsan_{idx}"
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
            assert res_t.returncode == 0 and "GATE2_CAM_MULTICAM_W19_ALL_PASS" in res_t.stdout, (
                f"[{tag} TSan] rc={res_t.returncode}\n{res_t.stdout}\n{res_t.stderr}"
            )
            print(f"  [{tag} TSan] PASS (0 data races)")

    print(f"  [PASS] Gate 2: {len(compilers)}/{len(compilers)} compiler(s) ASan+LSan+UBSan + TSan PASS")


def main() -> int:
    prop_policy, w16_core = gate1_static_and_contracts()
    gate2_dual_compiler_sanitizers(prop_policy, w16_core)
    print("ALL_CAM_MULTICAM_WAVE19_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
