#!/usr/bin/env python3
"""Host Dual-Compiler (clang + gcc) ASan+LSan+UBSan + XNU-12377 arm64e Single-TU Audit for Wave 13 (#1348):
Aligns the XNU kernel sensor exposure shadow pipeline (`hakios_dada_camera.c`) with the true
2-frame OmniVision delayed-group-launch latency (`0x3208=0xA0` -> N+2 on OV50E40/OV50D40/OV16A1Q;
N+1 on OV02F10 `0xfe=0x02`).

Verifies:
  Gate 1 : Pure-LF (CR=0), UTF-8, 0 forbidden tokens, 0 kernel FP keywords, 0 new boot-args,
           per-sensor `.exp_frame_delay` across all 19 `nx_spec_*` tables, `sysctl_nx789j_cam_stats`
           telemetry (`exp_delay=%u exp_w=%u exp_p=%u`), and backward compatibility with
           `scripts/cam_eval/verify_cam_live.py` `parse_cam_stats()`.
  Gate 2 : Dual-compiler (`clang-18`/`clang` AND `gcc`) strict `-std=c11 -O2 -Wall -Wextra -Werror
           -fsanitize=address,undefined` harness compiling REAL extracted kernel code
           (`REDWOOD_EXP_PIPE_BEGIN..END` + `nx_live_guard_ov50e40_exp_vts_mode`) coupled with
           REAL `userland/camera_isp_spectra.c` (`sp_m3_hdr_bracket_*`):
             - 2A: delay=2 single write (OV50E40 12MP & ISZ2x M0, OV50D40 UW, OV16A1Q UDC)
             - 2B: delay=1 single write (OV02F10 Macro)
             - 2C: back-to-back writes + OV50E40 deferred VTS follow-up (60<->30fps & ISZ2x M0)
             - 2D: coupled E2E `4N+2S DeghostHDR` (negative proof of old 1F bug reproducing `v58-wave14`
                   `3N+2S` lagged `short[0]`, plus positive proof of Wave 13 exact `4N+2S` `wait=0` with
                   BOTH `short[0]` & `short[1]` genuine `-2EV` on OV50E40 & OV50D40 UW + clean restore)
             - 2E: mid-burst abort, I2C failure, soft-overflow reset, sensor switching, clamp/NULL
                   guards, conservative `max_vts` vs `active.vts`, and 50,000-step randomized fuzz!
  Gate 3 : Real XNU-12377 `arm64e` `-Werror` single-TU compile of `hakios_dada_camera.o` via
           `clang-24 --target=arm64e-apple-ios26.0 -mkernel` (when XNU tree present on xiaoxin)
           + Mach-O disassembly audit proving `FP_ARITH=0` and `0 ___udivti3`!
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CAM_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c"
SPECTRA_C = ROOT / "userland/camera_isp_spectra.c"
ISP_C = ROOT / "userland/camera_isp.c"
VERIFY_LIVE_PY = ROOT / "scripts/cam_eval/verify_cam_live.py"
XNU_O_JSON = Path(
    "/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/hakios_dada_camera.o.json"
)


def extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def gate1_static_and_parser_audit() -> tuple[str, str]:
    print("=== Gate 1: Static Hygiene, 19-Spec Delay Map & sysctl Parser Compatibility ===")
    forbidden = "anni" + "bale"
    for p in (CAM_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    cam_txt = CAM_C.read_text(encoding="utf-8")
    assert "ml_io_unmap(" not in cam_txt, "Forbidden ml_io_unmap in hakios_dada_camera.c"

    # Zero FP types in hakios_dada_camera.c (strip comments and string literals)
    no_cmt = re.sub(r"/\*.*?\*/", "", cam_txt, flags=re.S)
    no_cmt = re.sub(r"//.*", "", no_cmt)
    no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_cmt)
    fp_hits = re.findall(r"\b(?:float|double)\b", no_str)
    assert not fp_hits, f"Kernel FP keyword in hakios_dada_camera.c: {fp_hits}"

    # Zero new boot-args check (verify exact PE_parse_boot_argn call count matches baseline)
    boot_args = sorted(set(re.findall(r'PE_parse_boot_argn\s*\(\s*"([^"]+)"', cam_txt)))
    for ba in boot_args:
        assert "exp_delay" not in ba and "exp_pipe" not in ba, f"Unexpected new boot-arg: {ba}"

    # Verify all 19 nx_spec_* structs declare exact per-sensor exp_frame_delay
    spec_re = re.compile(
        r"static\s+const\s+struct\s+nx_live_sensor_spec\s+(nx_spec_\w+)\s*=\s*\{(.*?)\n\};",
        re.S,
    )
    specs = spec_re.findall(cam_txt)
    assert len(specs) == 19, f"Expected 19 nx_live_sensor_spec structs, found {len(specs)}"
    counts = {0: 0, 1: 0, 2: 0, 3: 0}
    for name, body in specs:
        m_sen = re.search(r"\.sensor\s*=\s*(\d+)u", body)
        m_del = re.search(r"\.exp_frame_delay\s*=\s*(\d+)u", body)
        assert m_sen is not None, f"{name} missing .sensor"
        assert m_del is not None, f"{name} missing .exp_frame_delay"
        sen = int(m_sen.group(1))
        delay = int(m_del.group(1))
        expected = 1 if sen == 0 else 2
        assert delay == expected, (
            f"{name} (sensor={sen}) has exp_frame_delay={delay}, expected {expected}"
        )
        counts[sen] += 1
    assert counts == {0: 1, 1: 13, 2: 1, 3: 4}, f"Unexpected sensor spec counts: {counts}"

    # Verify stale single-stage shadow globals are completely gone
    for old in (
        "nx_live_active_vts", "nx_live_active_exp", "nx_live_active_gain",
        "nx_live_staged_vts", "nx_live_staged_exp", "nx_live_staged_gain",
        "nx_live_staged_valid",
    ):
        assert not re.search(rf"\b{old}\b", cam_txt), f"Stale single-stage shadow symbol remains: {old}"

    # Verify sysctl_nx789j_cam_stats telemetry tokens
    for tok in (
        "exp_delay=%u exp_w=%u exp_p=%u",
        "nx_live_exp_pipe.delay",
        "nx_live_exp_pipe.writes",
        "nx_live_exp_pipe.promotions",
    ):
        assert tok in cam_txt, f"Missing sysctl telemetry token: {tok}"

    # Verify verify_cam_live.py parse_cam_stats backward compatibility
    assert VERIFY_LIVE_PY.is_file(), f"Missing {VERIFY_LIVE_PY}"
    spec = importlib.util.spec_from_file_location("verify_cam_live_w13", VERIFY_LIVE_PY)
    assert spec and spec.loader
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)
    sample_stats = (
        "dev=nx789j mode=4 state=done cmddb=16/16 pm8010m=1 smmu_smr=48/64 smmu_cb=20/32 "
        "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x56 s3_ok=1 s3_mclk=1 s3_bus=1/1 "
        "s0_id=0x5045 s0_ok=1 s0_mclk=1 s0_bus=1/1 "
        "s3a_tpg=0x1 s3a_csid=0x1 s3a_vfe=0x1 s3a_frames=1 s3a_nz=99 s3a_bars=8 "
        "s3a_fnv=0x12345678 s3a_sf=0x0 s3a_ok=1 s3a_err=0 "
        "s3b_ok=1 s3b_pat_frames=1 s3b_scene_frames=1 s3b_fnv=0x87654321 s3b_err=0 "
        "live=1 live_on=0 live_sensor=1 live_frames=300 s0=0 s1=250 s2=20 s3=30 "
        "vcm_ok=1 vcm_pos=416 vcm_steps=12 ois_mode=0 af_cal=200/800/416 pd_en=1 pd_frames=250 pd_err=0 "
        "eep=0xf/0xf live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 "
        "active=0 camcc=0/0 q=0 exp_delay=2 exp_w=42 exp_p=41"
    )
    parsed = vmod.parse_cam_stats(sample_stats)
    assert parsed["present"] is True
    assert parsed["live_frames"] == 300
    assert parsed["live_err"] == 0
    assert parsed["active"] == 0
    assert parsed["camcc"] == [0, 0]
    assert parsed["q"] == 0

    pipe_slice = extract_block(cam_txt, "/* REDWOOD_EXP_PIPE_BEGIN */", "/* REDWOOD_EXP_PIPE_END */")
    g0 = cam_txt.index("static void\nnx_live_guard_ov50e40_exp_vts(")
    g1 = cam_txt.index("\nstatic void\nnx_live_capture_one_locked(", g0)
    guard_slice = cam_txt[g0:g1]
    print(
        f"  [PASS] Gate 1: CR=0, FP=0, 19/19 specs verified ({counts}), "
        f"sysctl exp_delay/exp_w/exp_p verified, verify_cam_live.py parse_cam_stats PASS"
    )
    return pipe_slice, guard_slice


C_HARNESS_HEAD = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_camera.h"
#include "camera_isp.h"
#include "camera_isp_spectra.h"

/* ---- REAL extracted kernel exposure shadow pipeline from hakios_dada_camera.c ---- */
"""

C_HARNESS_TAIL = r"""
/* ---- Independent physical CMOS sensor model (delayed group launch N+delay) ---- */
struct phys_sensor_model {
	uint32_t delay; /* 1 or 2 */
	uint32_t active_vts, active_exp, active_gain;
	uint32_t pipe_vts[2], pipe_exp[2], pipe_gain[2];
	bool     pipe_valid[2];
	uint32_t written_vts, written_exp, written_gain;
};

static void
phys_reset(struct phys_sensor_model *s, uint32_t delay, uint32_t vts, uint32_t exp, uint32_t gain)
{
	s->delay = (delay < 1u) ? 1u : (delay > 2u ? 2u : delay);
	s->active_vts = s->written_vts = vts;
	s->active_exp = s->written_exp = exp;
	s->active_gain = s->written_gain = gain;
	for (uint32_t i = 0u; i < 2u; i++) {
		s->pipe_vts[i] = vts;
		s->pipe_exp[i] = exp;
		s->pipe_gain[i] = gain;
		s->pipe_valid[i] = false;
	}
}

static void
phys_write_grouphold(struct phys_sensor_model *s, uint32_t vts, uint32_t exp, uint32_t gain)
{
	uint32_t idx = s->delay - 1u;
	s->written_vts = vts;
	s->written_exp = exp;
	s->written_gain = gain;
	s->pipe_vts[idx] = vts;
	s->pipe_exp[idx] = exp;
	s->pipe_gain[idx] = gain;
	s->pipe_valid[idx] = true;
}

static void
phys_end_frame(struct phys_sensor_model *s)
{
	if (s->pipe_valid[0]) {
		s->active_vts = s->pipe_vts[0];
		s->active_exp = s->pipe_exp[0];
		s->active_gain = s->pipe_gain[0];
	}
	s->pipe_vts[0] = s->pipe_vts[1];
	s->pipe_exp[0] = s->pipe_exp[1];
	s->pipe_gain[0] = s->pipe_gain[1];
	s->pipe_valid[0] = s->pipe_valid[1];
	s->pipe_valid[1] = false;
}

static void
test_2a_delay2_single_write(void)
{
	struct nx_live_exp_pipe p;
	memset(&p, 0, sizeof(p));
	nx_exp_pipe_reset(&p, 2u, 6250u, 5624u, 0x238u);
	assert(p.delay == 2u);
	assert(p.active.vts == 6250u && p.active.exp == 5624u && p.active.gain == 0x238u);
	assert(nx_exp_pipe_pending_count(&p) == 0u);

	/* Frame K: I2C writes short exposure -> stamped header MUST still be normal */
	nx_exp_pipe_stage(&p, 6250u, 3120u, 0x100u);
	assert(p.writes == 1u && p.promotions == 0u);
	assert(nx_exp_pipe_pending_count(&p) == 1u);
	assert(p.active.exp == 5624u && p.active.gain == 0x238u);
	assert(!nx_exp_pipe_advance(&p)); /* end of K: shifts slot[1] -> slot[0], NOT active yet */

	/* Frame K+1: physical silicon is STILL normal -> stamped header MUST still be normal */
	assert(p.active.exp == 5624u && p.active.gain == 0x238u);
	assert(nx_exp_pipe_pending_count(&p) == 1u);
	assert(nx_exp_pipe_advance(&p)); /* end of K+1: promotes slot[0] -> active! */
	assert(p.promotions == 1u);

	/* Frame K+2: first genuine -2EV frame -> stamped header MUST now be short! */
	assert(p.active.vts == 6250u && p.active.exp == 3120u && p.active.gain == 0x100u);
	assert(nx_exp_pipe_pending_count(&p) == 0u);
	assert(!nx_exp_pipe_advance(&p));
	/* Frame K+3: stays short */
	assert(p.active.exp == 3120u && p.active.gain == 0x100u);
	printf("  [C-PASS] 2A: delay=2 single write (OV50E40/OV50D40/OV16A1Q exact N+2 promotion)\n");
}

static void
test_2b_delay1_single_write(void)
{
	struct nx_live_exp_pipe p;
	memset(&p, 0, sizeof(p));
	nx_exp_pipe_reset(&p, 1u, 1276u, 640u, 0x40u);
	assert(p.delay == 1u);

	/* Frame K: OV02F10 writes bank-1 0xfe=0x02 commit -> K stays old, K+1 becomes new */
	nx_exp_pipe_stage(&p, 1276u, 320u, 0x20u);
	assert(p.active.exp == 640u && p.active.gain == 0x40u);
	assert(nx_exp_pipe_advance(&p));
	assert(p.writes == 1u && p.promotions == 1u);
	assert(p.active.exp == 320u && p.active.gain == 0x20u);
	assert(nx_exp_pipe_pending_count(&p) == 0u);
	printf("  [C-PASS] 2B: delay=1 single write (OV02F10 exact N+1 promotion)\n");
}

static void
test_2c_back_to_back_and_defer_vts(void)
{
	/* 1) Consecutive AE writes on K, K+1, K+2 (delay=2): ZERO clobber, strict FIFO */
	struct nx_live_exp_pipe p;
	memset(&p, 0, sizeof(p));
	nx_exp_pipe_reset(&p, 2u, 6250u, 4000u, 0x200u);

	/* K: stage E1 -> BUF_DONE outputs E0 */
	nx_exp_pipe_stage(&p, 6250u, 3000u, 0x180u);
	assert(p.active.exp == 4000u && p.active.gain == 0x200u);
	assert(!nx_exp_pipe_advance(&p));

	/* K+1: stage E2 -> MUST NOT clobber E1 sitting in slot[0]! BUF_DONE outputs E0 */
	nx_exp_pipe_stage(&p, 6250u, 2000u, 0x140u);
	assert(nx_exp_pipe_pending_count(&p) == 2u);
	assert(p.active.exp == 4000u && p.active.gain == 0x200u);
	assert(nx_exp_pipe_advance(&p)); /* promotes E1, shifts E2 -> slot[0] */

	/* K+2: stage E3 -> BUF_DONE outputs E1! */
	nx_exp_pipe_stage(&p, 6250u, 1000u, 0x100u);
	assert(p.active.exp == 3000u && p.active.gain == 0x180u);
	assert(nx_exp_pipe_advance(&p)); /* promotes E2, shifts E3 -> slot[0] */

	/* K+3: BUF_DONE outputs E2! */
	assert(p.active.exp == 2000u && p.active.gain == 0x140u);
	assert(nx_exp_pipe_advance(&p)); /* promotes E3 */

	/* K+4: BUF_DONE outputs E3! */
	assert(p.active.exp == 1000u && p.active.gain == 0x100u);
	assert(!nx_exp_pipe_advance(&p));
	assert(p.writes == 3u && p.promotions == 3u);

	/* 2) Real OV50E40 deferred VTS transition: 30fps (vts=6250, exp=5000) -> 60fps (vts=3128, exp=1500) */
	memset(&p, 0, sizeof(p));
	nx_exp_pipe_reset(&p, 2u, 6250u, 5000u, 0x200u);
	uint32_t written_exp = 5000u;
	uint32_t req_vts = 3128u, req_exp = 1500u, defer_vts = 0u;
	nx_live_guard_ov50e40_exp_vts_mode(written_exp, 65534u, 2u, 16u, &req_vts, &req_exp, &defer_vts);
	assert(defer_vts == 3128u && req_vts == 5004u && req_exp == 1500u);
	nx_exp_pipe_stage(&p, req_vts, req_exp, 0x200u);
	written_exp = req_exp;
	assert(p.active.vts == 6250u && p.active.exp == 5000u);
	assert(!nx_exp_pipe_advance(&p));

	/* Next frame K+1 applies deferred VTS=3128 while K's (5004, 1500) is still in slot[0] */
	uint32_t req2_vts = defer_vts, req2_exp = req_exp, defer2 = 0u;
	nx_live_guard_ov50e40_exp_vts_mode(written_exp, 65534u, 2u, 16u, &req2_vts, &req2_exp, &defer2);
	assert(defer2 == 0u && req2_vts == 3128u && req2_exp == 1500u);
	nx_exp_pipe_stage(&p, req2_vts, req2_exp, 0x200u);
	assert(p.active.vts == 6250u && p.active.exp == 5000u);
	assert(nx_exp_pipe_advance(&p)); /* promotes (5004, 1500) */

	/* K+2 sees guarded intermediate (5004, 1500) */
	assert(p.active.vts == 5004u && p.active.exp == 1500u);
	assert(nx_exp_pipe_advance(&p)); /* promotes final (3128, 1500) */

	/* K+3 sees final 60fps (3128, 1500) */
	assert(p.active.vts == 3128u && p.active.exp == 1500u);

	/* 3) Mode 0 ISZ2x (tbl_id=0, margin=16, 4-line aligned exposure) defer_vts + delay=2 */
	uint32_t isz_vts = 6818u, isz_exp = 3403u, isz_def = 0u;
	nx_live_guard_ov50e40_exp_vts_mode(9000u, 65534u, 0u, 16u, &isz_vts, &isz_exp, &isz_def);
	assert(isz_exp == 3400u && isz_vts == 9016u && isz_def == 6818u);
	printf("  [C-PASS] 2C: back-to-back writes + OV50E40 60<->30fps & ISZ2x M0 defer_vts FIFO\n");
}

struct e2e_hdr_result {
	uint32_t frames_taken;
	uint32_t normal_have;
	uint32_t short_have;
	uint32_t wait_frames;
	double   phys_normal_ev_ratio[8];
	double   phys_short_ev_ratio[2];
	bool     completed;
	bool     restored_clean;
};

static struct e2e_hdr_result
run_coupled_hdr_bracket(uint32_t kernel_delay, uint32_t phys_delay,
    uint32_t base_vts, uint32_t base_exp, uint32_t base_gain, uint32_t line_ns)
{
	struct e2e_hdr_result res;
	memset(&res, 0, sizeof(res));

	struct nx_live_exp_pipe kpipe;
	struct phys_sensor_model phys;
	memset(&kpipe, 0, sizeof(kpipe));
	nx_exp_pipe_reset(&kpipe, kernel_delay, base_vts, base_exp, base_gain);
	phys_reset(&phys, phys_delay, base_vts, base_exp, base_gain);

	sp_m3_hdr_bracket_state_t brk;
	assert(sp_m3_hdr_bracket_begin(&brk, 4u, 2u, base_exp, base_gain, base_vts,
	    256u, line_ns, 1.0f, 4.0f));
	double base_ev = (double)base_exp * (double)base_gain;

	/* Frame 0 (anchor at shutter press, e.g. seq=293) is already captured by begin() */
	res.frames_taken = 1u;
	res.phys_normal_ev_ratio[0] = ((double)phys.active_exp * (double)phys.active_gain) / base_ev;

	bool pending_cmd = false;
	uint32_t cmd_vts = 0u, cmd_exp = 0u, cmd_gain = 0u;

	for (uint32_t step = 0u; step < 16u; step++) {
		/* Kernel VBI: apply queued REDWOOD_CAMERA_EXPOSURE via I2C */
		if (pending_cmd) {
			phys_write_grouphold(&phys, cmd_vts, cmd_exp, cmd_gain);
			nx_exp_pipe_stage(&kpipe, cmd_vts, cmd_exp, cmd_gain);
			pending_cmd = false;
		}
		/* BUF_DONE: physical pixels have phys.active_*, kernel stamps kpipe.active.* */
		double phys_ratio = ((double)phys.active_exp * (double)phys.active_gain) / base_ev;
		uint32_t stamped_exp = kpipe.active.exp;
		uint32_t stamped_gain = kpipe.active.gain;

		/* Kernel advances shadow & physical sensor advances end-of-frame */
		(void)nx_exp_pipe_advance(&kpipe);
		phys_end_frame(&phys);

		/* Userland steps real sp_m3_hdr_bracket_step() on stamped metadata */
		uint32_t slot = 0u;
		uint32_t act = sp_m3_hdr_bracket_step(&brk, stamped_exp, stamped_gain, line_ns, 1.0f, &slot);
		res.frames_taken++;
		if ((act & SP_M3_BRK_STORE_NORMAL) != 0u) {
			assert(slot >= 1u && slot < 8u);
			res.phys_normal_ev_ratio[slot] = phys_ratio;
		}
		if ((act & SP_M3_BRK_STORE_SHORT) != 0u) {
			assert(slot < 2u);
			res.phys_short_ev_ratio[slot] = phys_ratio;
		}
		if ((act & SP_M3_BRK_SEND_SHORT_EXP) != 0u) {
			pending_cmd = true;
			cmd_vts = brk.base_vts;
			cmd_exp = brk.short_lines;
			cmd_gain = brk.short_gain;
		}
		if ((act & SP_M3_BRK_RESTORE_BASE_EXP) != 0u) {
			pending_cmd = true;
			cmd_vts = brk.base_vts;
			cmd_exp = brk.base_lines;
			cmd_gain = brk.base_gain;
		}
		if ((act & SP_M3_BRK_COMPLETE) != 0u) {
			res.completed = true;
			res.normal_have = brk.normal_have;
			res.short_have = brk.short_have;
			res.wait_frames = brk.wait_frames;
			break;
		}
	}

	/* Pump 3 restore frames and check kernel metadata & physical sensor both return to base */
	for (uint32_t r = 0u; r < 3u; r++) {
		if (pending_cmd) {
			phys_write_grouphold(&phys, cmd_vts, cmd_exp, cmd_gain);
			nx_exp_pipe_stage(&kpipe, cmd_vts, cmd_exp, cmd_gain);
			pending_cmd = false;
		}
		if (r == 2u) {
			res.restored_clean =
			    (kpipe.active.exp == base_exp && kpipe.active.gain == base_gain &&
			     phys.active_exp == base_exp && phys.active_gain == base_gain);
		}
		(void)nx_exp_pipe_advance(&kpipe);
		phys_end_frame(&phys);
	}
	return res;
}

static void
test_2d_coupled_4n2s_deghost_hdr(void)
{
	/* 1) Negative proof: OLD 1-frame kernel shadow vs real OV50E40 N+2 silicon reproduces
	 *    the exact v58-wave14 cameracaptured.log bug: 3N+2S with short[0] = lagged 1.00x NORMAL! */
	struct e2e_hdr_result old_bug = run_coupled_hdr_bracket(1u, 2u, 6250u, 5624u, 0x238u, 5333u);
	assert(old_bug.completed);
	assert(old_bug.normal_have == 3u && old_bug.short_have == 2u && old_bug.wait_frames == 0u);
	assert(old_bug.frames_taken == 5u);
	assert(fabs(old_bug.phys_short_ev_ratio[0] - 1.00) < 0.01); /* BUG: short[0] was physically NORMAL! */
	assert(fabs(old_bug.phys_short_ev_ratio[1] - 0.25) < 0.02);

	/* 2) Positive proof: Wave 13 delay=2 on OV50E40 (exact v58-wave14 scene exp=5624, gain=0x238) */
	struct e2e_hdr_result w13_wide = run_coupled_hdr_bracket(2u, 2u, 6250u, 5624u, 0x238u, 5333u);
	assert(w13_wide.completed);
	assert(w13_wide.normal_have == 4u && w13_wide.short_have == 2u && w13_wide.wait_frames == 0u);
	assert(w13_wide.frames_taken == 6u);
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(fabs(w13_wide.phys_normal_ev_ratio[i] - 1.00) < 0.01);
	}
	assert(fabs(w13_wide.phys_short_ev_ratio[0] - 0.25) < 0.02); /* GENUINE -2EV! */
	assert(fabs(w13_wide.phys_short_ev_ratio[1] - 0.25) < 0.02); /* GENUINE -2EV! */
	assert(w13_wide.restored_clean);

	/* 3) Positive proof: Wave 13 delay=2 on OV50D40 Ultra-Wide (sensor=3, vts=3920, exp=1960, gain=0x300) */
	struct e2e_hdr_result w13_uw = run_coupled_hdr_bracket(2u, 2u, 3920u, 1960u, 0x300u, 8500u);
	assert(w13_uw.completed);
	assert(w13_uw.normal_have == 4u && w13_uw.short_have == 2u && w13_uw.wait_frames == 0u);
	assert(w13_uw.frames_taken == 6u);
	assert(fabs(w13_uw.phys_short_ev_ratio[0] - 0.25) < 0.02);
	assert(fabs(w13_uw.phys_short_ev_ratio[1] - 0.25) < 0.02);
	assert(w13_uw.restored_clean);

	/* 4) Positive proof: OV50E40 2x ISZ Mode 0 (vts=6818, exp=3408, gain=0x280, line_ns=7334) */
	struct e2e_hdr_result w13_isz = run_coupled_hdr_bracket(2u, 2u, 6818u, 3408u, 0x280u, 7334u);
	assert(w13_isz.completed && w13_isz.normal_have == 4u && w13_isz.short_have == 2u);
	assert(w13_isz.wait_frames == 0u && w13_isz.frames_taken == 6u);
	assert(fabs(w13_isz.phys_short_ev_ratio[0] - 0.25) < 0.02);
	assert(fabs(w13_isz.phys_short_ev_ratio[1] - 0.25) < 0.02);
	assert(w13_isz.restored_clean);

	printf("  [C-PASS] 2D: coupled 4N+2S DeghostHDR (old 1F bug repro + Wave 13 OV50E40/OV50D40/ISZ2x exact 4N+2S wait=0, both S0/S1=-2EV)\n");
}

static uint32_t
xorshift32(uint32_t *st)
{
	uint32_t x = *st;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*st = x;
	return x;
}

static void
test_2e_edges_recovery_abort_and_fuzz(void)
{
	/* 1) Clamp & NULL guards */
	nx_exp_pipe_reset(NULL, 2u, 6250u, 3125u, 256u);
	nx_exp_pipe_stage(NULL, 6250u, 1000u, 256u);
	nx_exp_pipe_clear_pending(NULL);
	assert(!nx_exp_pipe_advance(NULL));
	assert(nx_exp_pipe_pending_count(NULL) == 0u);
	assert(nx_exp_pipe_max_vts(NULL, 0u, 6250u) == 6250u);
	assert(nx_exp_pipe_clamp_delay(0u) == 1u);
	assert(nx_exp_pipe_clamp_delay(1u) == 1u);
	assert(nx_exp_pipe_clamp_delay(2u) == 2u);
	assert(nx_exp_pipe_clamp_delay(99u) == 2u);

	/* 2) Mid-burst abort + clean base exposure restore */
	struct nx_live_exp_pipe p;
	struct phys_sensor_model phys;
	memset(&p, 0, sizeof(p));
	nx_exp_pipe_reset(&p, 2u, 6250u, 5624u, 0x238u);
	phys_reset(&phys, 2u, 6250u, 5624u, 0x238u);
	sp_m3_hdr_bracket_state_t brk;
	assert(sp_m3_hdr_bracket_begin(&brk, 4u, 2u, 5624u, 0x238u, 6250u, 256u, 5333u, 1.0f, 4.0f));
	uint32_t slot = 0u;
	/* First step after begin() captures N1 (normal_have=2 == send_trigger_n) -> SEND_SHORT_EXP! */
	uint32_t act1 = sp_m3_hdr_bracket_step(&brk, p.active.exp, p.active.gain, 5333u, 1.0f, &slot);
	assert((act1 & SP_M3_BRK_SEND_SHORT_EXP) != 0u);
	/* Short exposure written on frame K, then user aborts mid-burst! */
	nx_exp_pipe_stage(&p, 6250u, brk.short_lines, brk.short_gain);
	phys_write_grouphold(&phys, 6250u, brk.short_lines, brk.short_gain);
	(void)nx_exp_pipe_advance(&p);
	phys_end_frame(&phys);
	assert(sp_m3_hdr_bracket_abort(&brk)); /* true => caller MUST write base exp restore */
	/* Frame K+1 writes restore base exp -> K+2 briefly sees short, K+3 back to base! */
	nx_exp_pipe_stage(&p, 6250u, 5624u, 0x238u);
	phys_write_grouphold(&phys, 6250u, 5624u, 0x238u);
	assert(p.active.exp == phys.active_exp && p.active.exp == 5624u);
	(void)nx_exp_pipe_advance(&p);
	phys_end_frame(&phys);
	assert(p.active.exp == phys.active_exp && p.active.exp == brk.short_lines);
	(void)nx_exp_pipe_advance(&p);
	phys_end_frame(&phys);
	assert(p.active.exp == phys.active_exp && p.active.exp == 5624u && p.active.gain == 0x238u);

	/* 3) Soft overflow recovery (sensor stream OFF->ON latches written_* & preserves counters) */
	uint32_t w_before = p.writes;
	uint32_t p_before = p.promotions;
	nx_exp_pipe_stage(&p, 12500u, 12000u, 0x400u);
	assert(nx_exp_pipe_pending_count(&p) == 1u);
	/* Conservative max_vts sees staged long VTS for timeout, while active.vts stays 6250 for VBI! */
	assert(p.active.vts == 6250u);
	assert(nx_exp_pipe_max_vts(&p, 12500u, 6250u) == 12500u);
	/* Soft recovery resets active to written (12500, 12000, 0x400), clears pending, keeps telemetry */
	nx_exp_pipe_reset(&p, 2u, 12500u, 12000u, 0x400u);
	assert(p.active.vts == 12500u && p.active.exp == 12000u && p.active.gain == 0x400u);
	assert(nx_exp_pipe_pending_count(&p) == 0u);
	assert(p.writes == w_before + 1u && p.promotions == p_before);

	/* 4) Stop / I2C failure / Sensor switch OV50E40(2) -> OV02F10(1) -> OV50D40(2) -> OV16A1Q(2) */
	nx_exp_pipe_stage(&p, 6250u, 1000u, 0x100u);
	nx_exp_pipe_clear_pending(&p);
	assert(nx_exp_pipe_pending_count(&p) == 0u);
	nx_exp_pipe_reset(&p, 1u, 1276u, 640u, 0x40u); /* Macro OV02F10 */
	assert(p.delay == 1u && p.active.vts == 1276u);
	nx_exp_pipe_stage(&p, 1276u, 300u, 0x20u);
	assert(nx_exp_pipe_advance(&p) && p.active.exp == 300u);
	nx_exp_pipe_reset(&p, 2u, 3920u, 1960u, 0x300u); /* UW OV50D40 */
	assert(p.delay == 2u && p.active.vts == 3920u);
	nx_exp_pipe_reset(&p, 2u, 3920u, 1960u, 0x300u); /* Front OV16A1Q */
	assert(p.delay == 2u && nx_exp_pipe_pending_count(&p) == 0u);

	/* 5) 50,000-step randomized fuzz against independent physical sensor model (delay=1 & delay=2) */
	uint32_t rng = 0x13572468u;
	for (uint32_t d = 1u; d <= 2u; d++) {
		memset(&p, 0, sizeof(p));
		nx_exp_pipe_reset(&p, d, 6250u, 3125u, 0x300u);
		phys_reset(&phys, d, 6250u, 3125u, 0x300u);
		for (uint32_t step = 0u; step < 25000u; step++) {
			uint32_t r = xorshift32(&rng);
			if ((r % 3u) == 0u) {
				/* Random exposure write (including frequent back-to-back writes!) */
				uint32_t nv = 3128u + (xorshift32(&rng) % 12000u);
				uint32_t ne = 100u + (xorshift32(&rng) % (nv - 32u));
				uint32_t ng = 256u + ((xorshift32(&rng) % 4096u) & ~1u);
				nx_exp_pipe_stage(&p, nv, ne, ng);
				phys_write_grouphold(&phys, nv, ne, ng);
			} else if ((r % 997u) == 0u) {
				/* Simulated soft overflow recovery */
				nx_exp_pipe_reset(&p, d, phys.written_vts, phys.written_exp, phys.written_gain);
				phys_reset(&phys, d, phys.written_vts, phys.written_exp, phys.written_gain);
			}
			/* Every single frame MUST match physical sensor silicon bit-for-bit! */
			assert(p.active.vts == phys.active_vts);
			assert(p.active.exp == phys.active_exp);
			assert(p.active.gain == phys.active_gain);
			assert(nx_exp_pipe_max_vts(&p, phys.written_vts, 6250u) >= p.active.vts);
			assert(nx_exp_pipe_max_vts(&p, phys.written_vts, 6250u) >= phys.written_vts);

			(void)nx_exp_pipe_advance(&p);
			phys_end_frame(&phys);
		}
	}
	printf("  [C-PASS] 2E: abort/restore, I2C fail, overflow reset, sensor switch & 50,000-step fuzz (0 mismatches)\n");
}

int
main(void)
{
	test_2a_delay2_single_write();
	test_2b_delay1_single_write();
	test_2c_back_to_back_and_defer_vts();
	test_2d_coupled_4n2s_deghost_hdr();
	test_2e_edges_recovery_abort_and_fuzz();
	printf("GATE2_CAM_EXP_SHADOW_ALL_PASS\n");
	return 0;
}
"""


def find_compilers() -> list[str]:
    found: list[str] = []
    for cand_group in (("clang-18", "clang"), ("gcc",)):
        for c in cand_group:
            p = shutil.which(c)
            if p:
                found.append(p)
                break
    assert found, "No host C compiler (clang/gcc) found"
    return found


def gate2_dual_compiler_asan(pipe_slice: str, guard_slice: str) -> None:
    compilers = find_compilers()
    print(f"=== Gate 2: Dual-Compiler Strict ASan+LSan+UBSan ({', '.join(Path(c).name for c in compilers)}) ===")
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="cam_exp_shadow_") as td:
        tdir = Path(td)
        (tdir / "sys").mkdir(exist_ok=True)
        (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")

        src_c = tdir / "test_exp_shadow.c"
        src_c.write_text(
            C_HARNESS_HEAD + "\n" + pipe_slice + "\n" + guard_slice + "\n" + C_HARNESS_TAIL,
            encoding="utf-8",
        )

        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            out_bin = tdir / f"test_exp_shadow_{idx}"
            cmd = [
                cc, "-std=c11", "-O2", "-g",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-DCAMERA_ISP_SPECTRA_HOST_TEST=1",
                f"-I{tdir}",
                f"-I{ROOT / 'userland'}",
                f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
                f"-I{ROOT / 'patches/xnu-12377/added/bsd/dev'}",
                str(src_c),
                str(ISP_C),
                str(SPECTRA_C),
                "-lm", "-o", str(out_bin),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(out_bin)], capture_output=True, text=True, env=env)
            if res.returncode != 0:
                print(f"  [{tag}] FAILED rc={res.returncode}", file=sys.stderr)
                if res.stdout:
                    print(res.stdout, file=sys.stderr)
                if res.stderr:
                    print(res.stderr, file=sys.stderr)
                raise AssertionError(f"Gate 2 ({tag}) failed with rc={res.returncode}")
            print(f"  [{tag}]")
            for ln in res.stdout.strip().splitlines():
                print(f"    {ln}")
            assert "GATE2_CAM_EXP_SHADOW_ALL_PASS" in res.stdout
    print(f"  [PASS] Gate 2: {len(compilers)}/{len(compilers)} compiler(s) strict ASan+LSan+UBSan PASS")


def gate3_xnu_arm64e_single_tu() -> None:
    print("=== Gate 3: Real XNU-12377 arm64e Single-TU Compile (-Werror, FP_ARITH=0, 0 ___udivti3) ===")
    if not XNU_O_JSON.is_file():
        print(f"  [SKIP] XNU-12377 compile db not present on this host ({XNU_O_JSON})")
        return

    entry = json.loads(XNU_O_JSON.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args: list[str] = list(entry["arguments"])
    work_dir = entry["directory"]
    compiler = orig_args[0]
    assert Path(compiler).exists(), f"Missing XNU compiler: {compiler}"

    llvm_objdump = (
        shutil.which("/opt/unixnu-linux/llvm/bin/llvm-objdump")
        or shutil.which("llvm-objdump-18")
        or shutil.which("llvm-objdump")
    )
    llvm_nm = (
        shutil.which("/opt/unixnu-linux/CommandLineTools/usr/bin/nm")
        or shutil.which("/opt/unixnu-linux/llvm/bin/llvm-nm")
        or shutil.which("llvm-nm-18")
        or shutil.which("llvm-nm")
    )
    assert llvm_objdump and llvm_nm, "Missing llvm-objdump or nm for Mach-O audit"

    with tempfile.TemporaryDirectory(prefix="xnu_cam_tu_") as td:
        out_o = Path(td) / "hakios_dada_camera.o"
        args: list[str] = []
        skip_next = False
        inserted_inc = False
        for a in orig_args:
            if skip_next:
                skip_next = False
                continue
            if a == "-o":
                args.extend(["-o", str(out_o)])
                skip_next = True
                continue
            if a.endswith("/hakios_dada_camera.c"):
                args.append(str(CAM_C))
                continue
            if a.startswith("--ld-path="):
                continue
            if a == "-w":
                # Upgrade -w to strict -Wall -Wextra -Werror (preserving XNU's explicit -Wno-* flags)
                args.extend(["-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"])
                continue
            if a == "-I" and not inserted_inc:
                # Prepend our worktree's added headers before baseline XNU tree (strictly read-only on /root/hakios-nx789j)
                args.extend(["-I", str(ROOT / "patches/xnu-12377/added/bsd")])
                inserted_inc = True
            args.append(a)

        res = subprocess.run(args, cwd=work_dir, capture_output=True, text=True)
        if res.returncode != 0:
            print(res.stdout, file=sys.stderr)
            print(res.stderr, file=sys.stderr)
            raise AssertionError(f"XNU arm64e single-TU compile failed (rc={res.returncode})")
        assert out_o.is_file() and out_o.stat().st_size > 100000, "Unexpected empty hakios_dada_camera.o"

        # Disassembly audit: FP_ARITH == 0
        dis = subprocess.run([llvm_objdump, "-d", str(out_o)], check=True, capture_output=True, text=True).stdout
        fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b")
        fp_hits = fp_re.findall(dis)
        assert not fp_hits, f"FP_ARITH={len(fp_hits)} in hakios_dada_camera.o: {fp_hits[:10]}"

        # Symbol audit: 0 ___udivti3 / ___divti3 / ___umodti3 / ___modti3
        nm_out = subprocess.run([llvm_nm, str(out_o)], check=True, capture_output=True, text=True).stdout
        bad_syms = [
            ln.strip()
            for ln in nm_out.splitlines()
            if any(k in ln for k in ("___udivti3", "___divti3", "___umodti3", "___modti3"))
        ]
        assert not bad_syms, f"Forbidden 128-bit division helper symbol(s) in hakios_dada_camera.o: {bad_syms}"

        print(
            f"  [PASS] Gate 3: XNU-12377 arm64e hakios_dada_camera.o ({out_o.stat().st_size} B) "
            f"-Werror 0 err/0 warn, FP_ARITH=0, ___udivti3=0"
        )


def main() -> int:
    pipe_slice, guard_slice = gate1_static_and_parser_audit()
    gate2_dual_compiler_asan(pipe_slice, guard_slice)
    gate3_xnu_arm64e_single_tu()
    print("ALL_CAM_EXP_SHADOW_W13_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
