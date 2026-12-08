#!/usr/bin/env python3
"""Host Dual-Compiler (clang + gcc) ASan+LSan+UBSan + TSan + XNU-12377 arm64e Audit for Wave 15 DW9784 OIS:
Verifies DW9784 closed-loop OIS bring-up, VCM AF fault decoupling, mode transitions, runtime sysctl
toggle (`hw.nx789j_cam_ois`), periodic VBI safety watchdog, and `hw.nx789j_cam_stats` telemetry in
`patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c`.

Gates:
  Gate 1 : Static hygiene (pure LF CR=0, UTF-8, 0 forbidden tokens, 0 kernel FP keywords, 0 ml_io_unmap,
           0 PMIC 0x1ee/s7i writes on OIS/VCM paths, hw.nx789j_cam_ois sysctl + expanded cam_stats
           tokens + verify_cam_live.py parse_cam_stats backward compatibility).
  Gate 2 : Dual-compiler (clang + gcc) strict `-std=c11 -O2 -Wall -Wextra -Werror` ASan+LSan+UBSan AND
           TSan harness compiling REAL extracted `REDWOOD_OIS_FSM_BEGIN..END` from `hakios_dada_camera.c`:
             - 2A: Cold-start STILL closed-loop init + 0x7011==0x0000 readback -> ois_mode=1
             - 2B: Init NACK / readback mismatch -> safe center-hold degrade (ois_mode=0, ois_fault=1)
                   while keeping VCM AF (`vcm_ok=1`) completely intact (decoupled!)
             - 2C: STILL <-> MOVIE (2-op submode switch) AND CENTER/OFF -> STILL/MOVIE re-enable
                   (MUST emit 4 ops: 0x7012=1, 0x7011=0 BEFORE 0x7013/0x7014!) + idempotent noop
             - 2D: Runtime `hw.nx789j_cam_ois` toggle (1->0 forces CENTER & ois_mode=0; 0->1 clears
                   latched fault & restores active closed-loop STILL/MOVIE)
             - 2E: Periodic VBI watchdog (skips HFR short VBI <1200us; probes every 30 frames; transient
                   single fault recovers on next frame; 3 consecutive faults degrade safely to center-hold)
             - 2F: Stream-stop telemetry retention (`ois_mode=0`, `ois_last/ois_ok/ois_err/ois_cal` kept),
                   invalid/NULL bounds & 50,000-step randomized fuzz
             - 2G: Multi-threaded TSan concurrent atomic stats reader + FSM/sysctl writers (0 data races)
  Gate 3 : Real XNU-12377 `arm64e` `-Werror` single-TU compile of `hakios_dada_camera.o` verifying
           `FP_ARITH=0` and `0 ___udivti3`.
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
VERIFY_LIVE_PY = ROOT / "scripts/cam_eval/verify_cam_live.py"
XNU_O_JSON = Path(
    "/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/hakios_dada_camera.o.json"
)


def extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def gate1_static_and_hygiene() -> str:
    print("=== Gate 1: Static Hygiene, PMIC 0x1ee/s7i Zero-Write & sysctl Parser Compatibility ===")
    forbidden = "anni" + "bale"
    for p in (CAM_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    cam_txt = CAM_C.read_text(encoding="utf-8")
    assert "ml_io_unmap(" not in cam_txt, "Forbidden ml_io_unmap in hakios_dada_camera.c"

    # Strip comments & string literals for kernel FP keyword audit
    no_cmt = re.sub(r"/\*.*?\*/", "", cam_txt, flags=re.S)
    no_cmt = re.sub(r"//.*", "", no_cmt)
    no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_cmt)
    fp_hits = re.findall(r"\b(?:float|double)\b", no_str)
    assert not fp_hits, f"Kernel FP keyword in hakios_dada_camera.c: {fp_hits}"

    # Verify zero PMIC 0x1ee / s7i writes in OIS/VCM functions (pmic_wr=0 redline)
    ois_vcm_idx = cam_txt.index("/* REDWOOD_OIS_FSM_BEGIN */")
    csiphy_idx = cam_txt.index("/* ---- Unified SM8750 CSIPHY1", ois_vcm_idx)
    ois_region = cam_txt[ois_vcm_idx:csiphy_idx]
    ois_code = re.sub(r"/\*.*?\*/", "", ois_region, flags=re.S)
    ois_code = re.sub(r"//.*", "", ois_code)
    assert "0x1ee" not in ois_code.lower(), "Forbidden PMIC 0x1ee reference in OIS/VCM code!"
    assert "s7i" not in ois_code.lower(), "Forbidden PMIC s7i reference in OIS/VCM code!"
    assert not re.search(r"\b(?:pmic|spmi)_", ois_code, re.I), "Forbidden PMIC/SPMI call in OIS/VCM code!"

    # Verify runtime sysctl + expanded cam_stats tokens
    for tok in (
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_cam_ois",
        "sysctl_nx789j_cam_ois",
        "char buf[1280];",
        "ois_en=%u ois_err=%u ois_fault=%u ois_ok=%llu ois_cal=%u ois_last=%u ois_rb=0x%04x ois_rec=%u/%u ois_srvoff=%u ois_rty=%u ois_dfr=%u",
        "ois_probe=%u ois_st=%s vcm_sync=%u",
        "ois_sw=%u/%u cam_sw=%u",
        "nx_live_started_mode",
        "nx_cam_sensor_exp_delay_expected",
        "nx_cam_sensor_supports_ois",
        "nx_ois_fsm_should_defer_runtime_switch",
        "nx_ois_fsm_short_vbi_focus_budget",
        "nx_live_ois_wdog_service_locked",
        "nx_live_ois_center_safe_locked",
        "nx_ois_fsm_wdog_due_burst",
        "nx_ois_fsm_record_wdog_retry",
        "nx_ois_fsm_on_wdog_sample_ex",
        "nx_ois_fsm_on_recovery_result",
        "nx_ois_fsm_plan_servo_off",
        "nx_ois_fsm_on_servo_off",
        "nx_ois_fsm_record_probe",
        "nx_ois_fsm_set_vcm_init_sync",
        "nx_ois_fsm_state_label",
        "nx_ois_fsm_resolve_init_abi",
        "nx_dw9784_eval_init_readback",
        "NX_DW9784_OIS_SERVO_OFF",
    ):
        assert tok in cam_txt, f"Missing Wave 15-19 OIS symbol/token: {tok}"

    # Verify backward compatibility with verify_cam_live.py parse_cam_stats()
    assert VERIFY_LIVE_PY.is_file(), f"Missing {VERIFY_LIVE_PY}"
    spec = importlib.util.spec_from_file_location("verify_cam_live_w15_ois", VERIFY_LIVE_PY)
    assert spec and spec.loader
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)

    for live_on, ois_mode, ois_rb, ois_probe, ois_st, vcm_sync in (
        (1, 1, "0x0000", 1, "active", 1),
        (1, 2, "0x0000", 1, "active", 0),
        (0, 0, "0x0001", 1, "standby", 1),
        (0, 0, "0xffff", 0, "unprobed", 0),
    ):
        sample = (
            "dev=nx789j mode=4 state=done cmddb=16/16 pm8010m=1 smmu_smr=48/64 smmu_cb=20/32 "
            "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x56 s3_ok=1 s3_mclk=1 s3_bus=1/1 "
            "s0_id=0x5045 s0_ok=1 s0_mclk=1 s0_bus=1/1 "
            "s3a_tpg=0x1 s3a_csid=0x1 s3a_vfe=0x1 s3a_frames=1 s3a_nz=99 s3a_bars=8 "
            "s3a_fnv=0x12345678 s3a_sf=0x0 s3a_ok=1 s3a_err=0 "
            "s3b_ok=1 s3b_pat_frames=1 s3b_scene_frames=1 s3b_fnv=0x87654321 s3b_err=0 "
            f"live=1 live_on={live_on} live_sensor=1 live_frames=300 s0=0 s1=300 s2=0 s3=0 "
            f"vcm_ok={live_on} vcm_pos=416 vcm_steps=12 ois_mode={ois_mode} af_cal=200/800/416 "
            "pd_en=1 pd_frames=250 pd_err=0 eep=0xf/0xf "
            f"live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held={3 if live_on else 0} "
            f"active={live_on} camcc={live_on}/{live_on} q=0 exp_delay=2 exp_w=42 exp_p=41 "
            f"ois_en=1 ois_err=0 ois_fault=0 ois_ok=11 ois_cal=1 ois_last=1 ois_rb={ois_rb} "
            f"ois_rec=1/1 ois_srvoff=1 ois_rty=2 ois_dfr=4 ois_probe={ois_probe} ois_st={ois_st} vcm_sync={vcm_sync} ois_sw=3/1 cam_sw=5"
        )
        parsed = vmod.parse_cam_stats(sample)
        assert parsed["present"] is True
        assert parsed["ois_mode"] == ois_mode
        assert parsed["live_on"] == live_on
        assert parsed["live_err"] == 0

    fsm_slice = extract_block(cam_txt, "/* REDWOOD_OIS_FSM_BEGIN */", "/* REDWOOD_OIS_FSM_END */")
    print("  [PASS] Gate 1: CR=0, FP=0, 0 PMIC 0x1ee/s7i writes, hw.nx789j_cam_ois & cam_stats parser PASS")
    return fsm_slice


C_HARNESS_HEAD = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_camera.h"
#include "nx789j_cam_tables.h"

/* ---- REAL extracted DW9784 OIS closed-loop FSM from hakios_dada_camera.c ---- */
"""

C_HARNESS_TAIL = r"""
/* ---- Simulated DW9784 hardware register model (0x72) ---- */
struct sim_dw9784 {
	uint16_t reg_mode;      /* 0x7012 */
	uint16_t reg_center;    /* 0x7011 (0=ON, 1=CENTER_HOLD, 2=SERVO_OFF) */
	uint16_t reg_submode;   /* 0x7013 (0x8000=STILL, 0x8001=MOVIE) */
	uint16_t reg_commit;    /* 0x7014 */
	uint16_t reg_vcm_dac;   /* 0xD013 */
	bool     inject_wr_nack;
	bool     inject_rd_nack;
	bool     inject_brownout; /* DSP resets 0x7011 -> 0x0001 unexpectedly */
	bool     vcm_ok;
	uint32_t center_fallback_calls;
};

static void
sim_hw_init(struct sim_dw9784 *hw)
{
	memset(hw, 0, sizeof(*hw));
	hw->reg_center = NX_DW9784_OIS_CENTER_HOLD;
	hw->reg_vcm_dac = (uint16_t)(NX_DW9784_INIT_CODE << NX_DW9784_DATA_SHIFT);
	hw->vcm_ok = true;
}

static bool
sim_hw_exec_plan(struct sim_dw9784 *hw, struct nx_ois_fsm *fsm,
    const struct nx_ois_plan *plan, bool is_init, uint64_t frame)
{
	bool writes_ok = true;
	for (uint32_t i = 0u; i < plan->nops; i++) {
		if (hw->inject_wr_nack) {
			writes_ok = false;
			break;
		}
		uint16_t r = plan->ops[i].reg;
		uint16_t v = plan->ops[i].val;
		if (r == NX_DW9784_REG_OIS_MODE) hw->reg_mode = v;
		else if (r == NX_DW9784_REG_OIS_CENTER) hw->reg_center = v;
		else if (r == NX_DW9784_REG_OIS_SUBMODE) hw->reg_submode = v;
		else if (r == NX_DW9784_REG_OIS_COMMIT) hw->reg_commit = v;
	}
	bool rb_ok = false;
	uint16_t rb_val = 0xffffu;
	if (writes_ok && plan->verify_reg0 != 0u) {
		if (!hw->inject_rd_nack) {
			rb_ok = true;
			rb_val = hw->inject_brownout ? NX_DW9784_OIS_CENTER_HOLD : hw->reg_center;
		}
	}
	bool degrade = nx_ois_fsm_on_transition_result(fsm, plan, writes_ok, rb_ok, rb_val, is_init, frame);
	if (degrade) {
		hw->reg_mode = 0x0001u;
		hw->reg_center = NX_DW9784_OIS_CENTER_HOLD;
		hw->center_fallback_calls++;
	}
	return writes_ok && (plan->verify_reg0 == 0u || (rb_ok && rb_val == plan->verify_exp0));
}

static void
test_2a_cold_start_still_closed_loop(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);

	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(!plan.is_noop);
	assert(plan.nops == 4u);
	assert(plan.ops[0].reg == NX_DW9784_REG_OIS_MODE && plan.ops[0].val == 0x0001u);
	assert(plan.ops[1].reg == NX_DW9784_REG_OIS_CENTER && plan.ops[1].val == NX_DW9784_OIS_ON);
	assert(plan.ops[2].reg == NX_DW9784_REG_OIS_SUBMODE && plan.ops[2].val == NX_DW9784_OIS_STILL);
	assert(plan.ops[3].reg == NX_DW9784_REG_OIS_COMMIT && plan.ops[3].val == NX_DW9784_OIS_COMMIT_VAL);
	assert(plan.verify_reg0 == NX_DW9784_REG_OIS_CENTER && plan.verify_exp0 == NX_DW9784_OIS_ON);

	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL);
	assert(fsm.last_active_stat == NX_OIS_STAT_STILL);
	assert(fsm.ok_checks == 1u && fsm.total_err == 0u && fsm.fault_latched == 0u);
	assert(fsm.last_rb == NX_DW9784_OIS_ON);
	assert(hw.vcm_ok && hw.center_fallback_calls == 0u);
	printf("  [C-PASS] 2A: Cold-start STILL closed-loop init + 0x7011==0x0000 verified (ois_mode=1)\n");
}

static void
test_2b_init_fault_decoupled_from_vcm(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	/* Case 1: I2C write NACK during OIS init -> safe center-hold, VCM AF stays alive! */
	sim_hw_init(&hw);
	hw.inject_wr_nack = true;
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(!sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_OFF);
	assert(fsm.fault_latched == 1u && fsm.total_err == 1u && fsm.last_rb == 0xffffu);
	assert(hw.center_fallback_calls == 1u);
	assert(hw.vcm_ok); /* VCM AF strictly preserved */

	/* Case 2: 0x7011 readback mismatch (stuck in CENTER_HOLD=1) -> degraded to ois_mode=0, VCM AF preserved */
	sim_hw_init(&hw);
	hw.inject_brownout = true;
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(!sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_OFF && fsm.fault_latched == 1u);
	assert(fsm.total_err == 2u && fsm.last_rb == NX_DW9784_OIS_CENTER_HOLD);
	assert(hw.vcm_ok);
	printf("  [C-PASS] 2B: Init NACK & readback mismatch -> safe center-hold degrade (ois_mode=0, vcm_ok=1 preserved)\n");
}

static void
test_2c_mode_switches_and_center_reenable_fix(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);

	/* Start in STILL */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL);

	/* Redundant STILL is a noop */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, false, &plan));
	assert(plan.is_noop);

	/* STILL -> MOVIE while already active: 2 ops only (0x7013=0x8001, 0x7014=0x8000) */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, false, &plan));
	assert(!plan.is_noop && plan.nops == 2u);
	assert(plan.ops[0].reg == NX_DW9784_REG_OIS_SUBMODE && plan.ops[0].val == NX_DW9784_OIS_MOVIE);
	assert(plan.ops[1].reg == NX_DW9784_REG_OIS_COMMIT && plan.ops[1].val == NX_DW9784_OIS_COMMIT_VAL);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 5u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE && fsm.last_active_stat == NX_OIS_STAT_MOVIE);

	/* MOVIE -> CENTER: 2 ops (0x7012=1, 0x7011=1) + verify 0x7011==1 */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_CENTER, false, &plan));
	assert(!plan.is_noop && plan.nops == 2u);
	assert(plan.verify_exp0 == NX_DW9784_OIS_CENTER_HOLD);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 6u));
	assert(fsm.live_stat == NX_OIS_STAT_OFF && hw.reg_center == NX_DW9784_OIS_CENTER_HOLD);

	/* KEY BUG FIX: CENTER -> MOVIE MUST re-emit EnableOIS (0x7012=1, 0x7011=0) BEFORE 0x7013/0x7014! */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, false, &plan));
	assert(!plan.is_noop && plan.nops == 4u);
	assert(plan.ops[0].reg == NX_DW9784_REG_OIS_MODE && plan.ops[0].val == 0x0001u);
	assert(plan.ops[1].reg == NX_DW9784_REG_OIS_CENTER && plan.ops[1].val == NX_DW9784_OIS_ON);
	assert(plan.ops[2].reg == NX_DW9784_REG_OIS_SUBMODE && plan.ops[2].val == NX_DW9784_OIS_MOVIE);
	assert(plan.ops[3].reg == NX_DW9784_REG_OIS_COMMIT && plan.ops[3].val == NX_DW9784_OIS_COMMIT_VAL);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 7u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE && hw.reg_center == NX_DW9784_OIS_ON);

	/* ON mode */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_ON, false, &plan));
	assert(!plan.is_noop && plan.nops == 2u);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 8u));
	assert(fsm.live_stat == NX_OIS_STAT_ON);
	printf("  [C-PASS] 2C: STILL<->MOVIE & CENTER->MOVIE 4-op EnableOIS re-entry fix + noop verified\n");
}

static void
test_2d_runtime_sysctl_toggle_and_recovery(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);

	/* Active MOVIE mode */
	fsm.desired_abi = REDWOOD_CAM_OIS_MOVIE;
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE);

	/* sysctl hw.nx789j_cam_ois = 0 -> forces CENTER_HOLD (even if caller requests MOVIE) */
	nx_ois_fsm_set_enable(&fsm, 0u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, false, &plan));
	assert(!plan.is_noop && plan.target_stat == NX_OIS_STAT_OFF && plan.target_abi == REDWOOD_CAM_OIS_CENTER);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 10u));
	assert(fsm.live_stat == NX_OIS_STAT_OFF && hw.reg_center == NX_DW9784_OIS_CENTER_HOLD);

	/* Second call while disabled is noop */
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, false, &plan));
	assert(plan.is_noop);

	/* sysctl hw.nx789j_cam_ois = 1 -> re-enables desired MOVIE with 4-op EnableOIS */
	nx_ois_fsm_set_enable(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, fsm.desired_abi, false, &plan));
	assert(!plan.is_noop && plan.nops == 4u && plan.target_stat == NX_OIS_STAT_MOVIE);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 11u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE && hw.reg_center == NX_DW9784_OIS_ON);
	printf("  [C-PASS] 2D: Runtime sysctl hw.nx789j_cam_ois 1->0->1 center-hold & MOVIE restore verified\n");
}

static void
test_2e_periodic_vbi_watchdog_and_degrade(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.wdog_next_frame == NX_OIS_WDOG_PERIOD_FRAMES);

	/* Not due before frame 30; also skipped during short HFR VBI (298us < 1200us) */
	assert(!nx_ois_fsm_wdog_due(&fsm, 29u, 5000u));
	assert(!nx_ois_fsm_wdog_due(&fsm, 30u, 298u));
	assert(nx_ois_fsm_wdog_due(&fsm, 30u, 5000u));

	/* Healthy sample at frame 30 -> ok_checks++, next due at 60 */
	assert(!nx_ois_fsm_on_wdog_sample(&fsm, true, NX_DW9784_OIS_ON, 30u));
	assert(fsm.ok_checks == 2u && fsm.consec_err == 0u && fsm.wdog_next_frame == 60u);

	/* Transient single fault at frame 60 -> consec_err=1, schedules fast recheck at 61, recovers at 61 */
	assert(!nx_ois_fsm_on_wdog_sample(&fsm, false, 0xffffu, 60u));
	assert(fsm.consec_err == 1u && fsm.total_err == 1u && fsm.fault_latched == 0u && fsm.wdog_next_frame == 61u);
	assert(nx_ois_fsm_wdog_due(&fsm, 61u, 5000u));
	assert(!nx_ois_fsm_on_wdog_sample(&fsm, true, NX_DW9784_OIS_ON, 61u));
	assert(fsm.consec_err == 0u && fsm.ok_checks == 3u && fsm.wdog_next_frame == 91u);

	/* 3 consecutive DSP brownouts (0x7011 flipped to 0x0001) -> watchdog trips & degrades safely! */
	assert(!nx_ois_fsm_on_wdog_sample(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, 91u));
	assert(fsm.consec_err == 1u && fsm.live_stat == NX_OIS_STAT_STILL);
	assert(!nx_ois_fsm_on_wdog_sample(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, 92u));
	assert(fsm.consec_err == 2u && fsm.live_stat == NX_OIS_STAT_STILL);
	assert(nx_ois_fsm_on_wdog_sample(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, 93u)); /* TRIP! */
	assert(fsm.fault_latched == 1u && fsm.live_stat == NX_OIS_STAT_OFF && fsm.total_err == 4u);
	assert(!nx_ois_fsm_wdog_due(&fsm, 94u, 5000u)); /* stops polling once latched */

	/* Runtime sysctl=1 clears latched watchdog fault and cleanly recovers closed-loop STILL */
	nx_ois_fsm_set_enable(&fsm, 1u);
	assert(fsm.fault_latched == 0u && fsm.consec_err == 0u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, false, &plan));
	assert(plan.nops == 4u && sim_hw_exec_plan(&hw, &fsm, &plan, false, 95u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL && fsm.fault_latched == 0u);
	printf("  [C-PASS] 2E: Periodic VBI watchdog (HFR VBI skip, transient recovery, 3-strike degrade & sysctl recovery)\n");
}

static void
test_2f_stop_retention_and_50k_fuzz(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	/* NULL / invalid input safety */
	nx_ois_fsm_init(NULL, 1u);
	nx_ois_fsm_on_stream_start(NULL, 1u);
	nx_ois_fsm_on_stream_stop(NULL);
	nx_ois_fsm_set_enable(NULL, 1u);
	assert(!nx_ois_fsm_plan_transition(NULL, REDWOOD_CAM_OIS_STILL, false, &plan));
	assert(!nx_ois_fsm_plan_transition(&fsm, 99u, false, &plan));
	assert(!nx_ois_fsm_wdog_due(NULL, 100u, 5000u));
	assert(!nx_ois_fsm_on_wdog_sample(NULL, true, 0u, 100u));

	/* Stream stop retention */
	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	fsm.cal_applied = 1u;
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	nx_ois_fsm_on_stream_stop(&fsm);
	assert(fsm.live_stat == NX_OIS_STAT_OFF);
	assert(fsm.last_active_stat == NX_OIS_STAT_STILL);
	assert(fsm.ok_checks == 1u && fsm.cal_applied == 1u && fsm.last_rb == NX_DW9784_OIS_ON);

	/* 50,000-step randomized state-machine fuzz */
	uint32_t rng = 0x9784CAFEu;
	uint64_t frame = 1u;
	for (uint32_t step = 0u; step < 50000u; step++) {
		rng = rng * 1664525u + 1013904223u;
		uint32_t op = (rng >> 24) & 7u;
		hw.inject_wr_nack = ((rng >> 20) & 15u) == 0u;
		hw.inject_rd_nack = ((rng >> 16) & 15u) == 0u;
		hw.inject_brownout = ((rng >> 12) & 15u) == 0u;

		if (op == 0u) {
			nx_ois_fsm_on_stream_start(&fsm, (rng & 1u));
			frame = 1u;
		} else if (op == 1u) {
			nx_ois_fsm_on_stream_stop(&fsm);
		} else if (op == 2u) {
			nx_ois_fsm_set_enable(&fsm, (rng & 1u));
		} else if (op <= 5u) {
			uint32_t req_abi = (rng >> 4) & 3u;
			assert(nx_ois_fsm_plan_transition(&fsm, req_abi, false, &plan));
			if (!plan.is_noop) {
				(void)sim_hw_exec_plan(&hw, &fsm, &plan, false, frame);
			}
		} else {
			frame += ((rng >> 2) & 31u) + 1u;
			uint32_t vbi = ((rng & 3u) == 0u) ? 298u : 5000u;
			if (nx_ois_fsm_wdog_due(&fsm, frame, vbi)) {
				bool rb_ok = !hw.inject_rd_nack;
				uint16_t rb_v = hw.inject_brownout ? NX_DW9784_OIS_CENTER_HOLD : NX_DW9784_OIS_ON;
				(void)nx_ois_fsm_on_wdog_sample(&fsm, rb_ok, rb_v, frame);
			}
		}
		/* Core safety invariants must NEVER be violated */
		assert(fsm.live_stat <= NX_OIS_STAT_ON);
		assert(fsm.last_active_stat <= NX_OIS_STAT_ON);
		if (fsm.fault_latched != 0u) {
			assert(fsm.live_stat == NX_OIS_STAT_OFF);
		}
		assert(hw.vcm_ok);
	}
	printf("  [C-PASS] 2F: Stop telemetry retention, NULL/bounds guards & 50,000-step fuzz (0 invariant violations)\n");
}

/* ---- 2G: Multi-threaded TSan concurrency check (atomic stats reader vs locked FSM/sysctl writers) ---- */
static pthread_mutex_t g_live_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_exp_mtx  = PTHREAD_MUTEX_INITIALIZER;
static struct nx_ois_fsm g_fsm;
static uint32_t g_ois_enable = 1u;
static uint32_t g_sysctl_val = 1u;
static bool     g_sysctl_pending = false;
static int      g_stop_threads = 0;

static void *
tsan_stats_reader(void *arg)
{
	(void)arg;
	uint64_t reads = 0u;
	do {
		uint32_t mode = __atomic_load_n(&g_fsm.live_stat, __ATOMIC_RELAXED);
		uint32_t en   = __atomic_load_n(&g_ois_enable, __ATOMIC_RELAXED);
		uint32_t err  = __atomic_load_n(&g_fsm.total_err, __ATOMIC_RELAXED);
		uint32_t flt  = __atomic_load_n(&g_fsm.fault_latched, __ATOMIC_RELAXED);
		uint64_t okc  = __atomic_load_n(&g_fsm.ok_checks, __ATOMIC_RELAXED);
		uint32_t last = __atomic_load_n(&g_fsm.last_active_stat, __ATOMIC_RELAXED);
		uint32_t rb   = __atomic_load_n(&g_fsm.last_rb, __ATOMIC_RELAXED);
		uint32_t rok  = __atomic_load_n(&g_fsm.recov_ok, __ATOMIC_RELAXED);
		uint32_t ratt = __atomic_load_n(&g_fsm.recov_attempts, __ATOMIC_RELAXED);
		uint32_t soff = __atomic_load_n(&g_fsm.servo_off_cnt, __ATOMIC_RELAXED);
		uint32_t srb  = __atomic_load_n(&g_fsm.submode_rb, __ATOMIC_RELAXED);
		assert(mode <= NX_OIS_STAT_ON && en <= 1u && flt <= 1u && last <= NX_OIS_STAT_ON);
		assert(rok <= ratt);
		(void)err; (void)okc; (void)rb; (void)soff; (void)srb;
		reads++;
	} while (__atomic_load_n(&g_stop_threads, __ATOMIC_ACQUIRE) == 0);
	assert(reads > 0u);
	return NULL;
}

static void *
tsan_sysctl_writer(void *arg)
{
	(void)arg;
	for (uint32_t i = 0u; i < 4000u; i++) {
		uint32_t en = i & 1u;
		pthread_mutex_lock(&g_exp_mtx);
		__atomic_store_n(&g_ois_enable, en, __ATOMIC_RELEASE);
		g_sysctl_val = en;
		g_sysctl_pending = true;
		pthread_mutex_unlock(&g_exp_mtx);
	}
	return NULL;
}

static void
test_2g_tsan_concurrent_stats_and_sysctl(void)
{
	struct sim_dw9784 hw;
	sim_hw_init(&hw);
	nx_ois_fsm_init(&g_fsm, 1u);
	nx_ois_fsm_on_stream_start(&g_fsm, 1u);
	__atomic_store_n(&g_ois_enable, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_stop_threads, 0, __ATOMIC_RELEASE);

	pthread_t th_rd, th_sys;
	assert(pthread_create(&th_rd, NULL, tsan_stats_reader, NULL) == 0);
	assert(pthread_create(&th_sys, NULL, tsan_sysctl_writer, NULL) == 0);

	for (uint64_t f = 1u; f <= 4000u; f++) {
		pthread_mutex_lock(&g_live_mtx);
		bool have_sys = false;
		uint32_t sys_en = 1u;
		pthread_mutex_lock(&g_exp_mtx);
		if (g_sysctl_pending) {
			sys_en = g_sysctl_val;
			g_sysctl_pending = false;
			have_sys = true;
		}
		pthread_mutex_unlock(&g_exp_mtx);

		struct nx_ois_plan plan;
		if (have_sys) {
			nx_ois_fsm_set_enable(&g_fsm, sys_en);
			if (nx_ois_fsm_plan_transition(&g_fsm,
			    sys_en ? REDWOOD_CAM_OIS_STILL : REDWOOD_CAM_OIS_CENTER, false, &plan) && !plan.is_noop) {
				(void)sim_hw_exec_plan(&hw, &g_fsm, &plan, false, f);
			}
		} else if (nx_ois_fsm_wdog_due(&g_fsm, f, 5000u)) {
			(void)nx_ois_fsm_on_wdog_sample(&g_fsm, true, NX_DW9784_OIS_ON, f);
		}
		pthread_mutex_unlock(&g_live_mtx);
	}

	assert(pthread_join(th_sys, NULL) == 0);
	__atomic_store_n(&g_stop_threads, 1, __ATOMIC_RELEASE);
	assert(pthread_join(th_rd, NULL) == 0);
	printf("  [C-PASS] 2G: Multi-threaded stats reader + sysctl/VBI writer (0 data races)\n");
}

static void
test_2h_wdog_self_recovery_cooldown_and_budget(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL);

	/* Healthy sample with observational 0x7013 readback (bit15 cleared to 0x0000 must NOT false-trip!) */
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_ON, true, 0x0000u, 30u) == NX_OIS_WDOG_ACT_NONE);
	assert(fsm.submode_rb == 0x0000u && fsm.consec_err == 0u && fsm.fault_latched == 0u);

	/* Bounded smooth self-recovery: 3 recoveries spaced >= 60 frames apart succeed */
	uint64_t f = 60u;
	for (uint32_t k = 1u; k <= NX_OIS_MAX_RECOV_PER_SESSION; k++) {
		/* Strike 1: transient noise filter (re-probe at f+1, 0 writes) */
		assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, f) ==
		    NX_OIS_WDOG_ACT_NONE);
		assert(fsm.consec_err == 1u && fsm.wdog_next_frame == f + 1u);
		/* Strike 2: triggers NX_OIS_WDOG_ACT_RECOVER -> smooth 4-op EnableOIS re-lock */
		assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, f + 1u) ==
		    NX_OIS_WDOG_ACT_RECOVER);
		assert(nx_ois_fsm_plan_transition(&fsm, fsm.desired_abi, true, &plan));
		assert(plan.nops == 4u && plan.ops[1].val == NX_DW9784_OIS_ON);
		assert(!nx_ois_fsm_on_recovery_result(&fsm, &plan, true, true, NX_DW9784_OIS_ON, f + 1u));
		assert(fsm.live_stat == NX_OIS_STAT_STILL && fsm.consec_err == 0u && fsm.fault_latched == 0u);
		assert(fsm.recov_ok == k && fsm.recov_attempts == k && fsm.session_recov == k);
		assert(fsm.recov_cooldown_frame == f + 1u + NX_OIS_RECOV_COOLDOWN_FRAMES);
		f += 1u + NX_OIS_RECOV_COOLDOWN_FRAMES;
	}

	/* 4th fault in same session exhausts budget -> Strike 2 does NOT recover, Strike 3 safely degrades */
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, f) ==
	    NX_OIS_WDOG_ACT_NONE);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, f + 1u) ==
	    NX_OIS_WDOG_ACT_NONE);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, f + 2u) ==
	    NX_OIS_WDOG_ACT_DEGRADE);
	assert(fsm.fault_latched == 1u && fsm.live_stat == NX_OIS_STAT_OFF && hw.vcm_ok);

	/* Cooldown test + failed recovery -> immediate safe center-hold degrade */
	nx_ois_fsm_set_enable(&fsm, 1u);
	assert(fsm.session_recov == 0u && fsm.fault_latched == 0u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 400u));
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, false, 0xffffu, false, 0xffffu, 430u) == NX_OIS_WDOG_ACT_NONE);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, false, 0xffffu, false, 0xffffu, 431u) == NX_OIS_WDOG_ACT_RECOVER);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, true, &plan));
	assert(!nx_ois_fsm_on_recovery_result(&fsm, &plan, true, true, NX_DW9784_OIS_ON, 431u));
	/* Fault inside 60-frame cooldown (frame 461 < 491) -> no recovery thrashing, degrades on strike 3 */
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, 461u) ==
	    NX_OIS_WDOG_ACT_NONE);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, 462u) ==
	    NX_OIS_WDOG_ACT_NONE);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_CENTER_HOLD, false, 0xffffu, 463u) ==
	    NX_OIS_WDOG_ACT_DEGRADE);
	assert(fsm.fault_latched == 1u && fsm.live_stat == NX_OIS_STAT_OFF);

	/* Recovery write failure latches fault & requests center-hold immediately */
	nx_ois_fsm_set_enable(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(nx_ois_fsm_on_recovery_result(&fsm, &plan, false, false, 0xffffu, 600u));
	assert(fsm.fault_latched == 1u && fsm.live_stat == NX_OIS_STAT_OFF && hw.vcm_ok);
	printf("  [C-PASS] 2H: Watchdog bounded self-recovery (max=3, 60f cooldown, fail-degrade, 0x7013 safe telemetry)\n");
}

static void
test_2i_factory_servo_off_standby_zero_residual(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan, so_plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL && fsm.last_rb == NX_DW9784_OIS_ON);

	/* Verify exact factory ServoOff (0x7012=1, 0x7011=0x0002) + Standby (0xD002=0x0000) sequence */
	assert(!nx_ois_fsm_plan_servo_off(NULL));
	assert(nx_ois_fsm_plan_servo_off(&so_plan));
	assert(so_plan.nops == 3u && !so_plan.is_noop);
	assert(so_plan.ops[0].reg == NX_DW9784_REG_OIS_MODE   && so_plan.ops[0].val == 0x0001u);
	assert(so_plan.ops[1].reg == NX_DW9784_REG_OIS_CENTER && so_plan.ops[1].val == NX_DW9784_OIS_SERVO_OFF);
	assert(so_plan.ops[2].reg == NX_DW9784_REG_PWR_DN     && so_plan.ops[2].val == 0x0000u);

	nx_ois_fsm_on_servo_off(NULL, true);
	nx_ois_fsm_on_servo_off(&fsm, true);
	assert(fsm.servo_off_cnt == 1u);
	assert(fsm.live_stat == NX_OIS_STAT_OFF);
	assert(fsm.wdog_next_frame == 0u);
	assert(!nx_ois_fsm_wdog_due(&fsm, 1000u, 5000u)); /* 0 idle probes / 0 background wakeups */
	/* Telemetry proof of previous closed-loop run is retained across ServoOff exit */
	assert(fsm.last_active_stat == NX_OIS_STAT_STILL && fsm.last_rb == NX_DW9784_OIS_ON);
	printf("  [C-PASS] 2I: Factory ServoOff (0x7011=0x0002) + Standby (0xD002=0x0000) zero-residual exit verified\n");
}

static void *
tsan_w18_burst_reader(void *arg)
{
	struct nx_ois_fsm *fsm = (struct nx_ois_fsm *)arg;
	uint64_t acc = 0ULL;
	for (uint32_t i = 0u; i < 40000u; i++) {
		acc += __atomic_load_n(&fsm->wdog_defer_total, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->wdog_retries, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->total_err, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->fault_latched, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->ok_checks, __ATOMIC_RELAXED);
	}
	return (void *)(uintptr_t)(acc & 1ULL);
}

static void
test_2j_w18_burst_wdog_defer_and_retry(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL && fsm.total_err == 0u && fsm.fault_latched == 0u);

	/* 1. Continuous 5x shutter burst: repeated STILL mode writes are strict no-op (0 redundant I2C) */
	uint64_t ok_before = fsm.ok_checks;
	for (uint32_t s = 0u; s < 5u; s++) {
		assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, false, &plan));
		assert(plan.is_noop && plan.target_stat == NX_OIS_STAT_STILL);
	}
	assert(fsm.ok_checks == ok_before && hw.center_fallback_calls == 0u);

	/* 2. Burst-busy VBI (HDR bracket exposure / VCM AF) defers healthy periodic probe up to 4 frames,
	 *    then forces probe on frame 5 (zero starvation under continuous 60fps AF+AE sweeps!) */
	uint64_t f = fsm.wdog_next_frame;
	for (uint32_t d = 0u; d < NX_OIS_WDOG_MAX_BURST_DEFER; d++) {
		assert(!nx_ois_fsm_wdog_due_burst(&fsm, f + d, 5000u, true));
		assert(fsm.wdog_burst_defer == d + 1u);
		assert(__atomic_load_n(&fsm.wdog_defer_total, __ATOMIC_RELAXED) == d + 1u);
	}
	/* 5th consecutive busy VBI MUST fire watchdog (anti-starvation bound) and reset wdog_burst_defer */
	assert(nx_ois_fsm_wdog_due_burst(&fsm, f + NX_OIS_WDOG_MAX_BURST_DEFER, 5000u, true));
	assert(fsm.wdog_burst_defer == 0u);

	/* 3. Transient 1-read glitch recovered on bounded 500us retry -> ois_rty++, ois_err==0, ois_fault==0 */
	nx_ois_fsm_record_wdog_retry(&fsm);
	assert(__atomic_load_n(&fsm.wdog_retries, __ATOMIC_RELAXED) == 1u);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_ON, true, NX_DW9784_OIS_STILL,
	    f + NX_OIS_WDOG_MAX_BURST_DEFER) == NX_OIS_WDOG_ACT_NONE);
	assert(fsm.total_err == 0u && fsm.fault_latched == 0u && fsm.live_stat == NX_OIS_STAT_STILL);

	/* 4. Idle VBI immediately runs a 2-frame deferred probe with 0 extra wait */
	uint64_t f2 = fsm.wdog_next_frame;
	assert(!nx_ois_fsm_wdog_due_burst(&fsm, f2, 5000u, true));
	assert(!nx_ois_fsm_wdog_due_burst(&fsm, f2 + 1u, 5000u, true));
	assert(fsm.wdog_burst_defer == 2u);
	assert(nx_ois_fsm_wdog_due_burst(&fsm, f2 + 2u, 5000u, false));
	assert(fsm.wdog_burst_defer == 0u);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_ON, true, NX_DW9784_OIS_STILL,
	    f2 + 2u) == NX_OIS_WDOG_ACT_NONE);
	assert(fsm.total_err == 0u && fsm.fault_latched == 0u);

	/* 5. Active Strike 1/2 re-probe MUST NEVER be deferred even during burst_i2c_busy == true */
	uint64_t f3 = fsm.wdog_next_frame;
	assert(nx_ois_fsm_wdog_due_burst(&fsm, f3, 5000u, false));
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, false, 0xffffu, false, 0xffffu, f3) == NX_OIS_WDOG_ACT_NONE);
	assert(fsm.consec_err == 1u);
	uint32_t dfr_snap = __atomic_load_n(&fsm.wdog_defer_total, __ATOMIC_RELAXED);
	assert(nx_ois_fsm_wdog_due_burst(&fsm, f3 + 1u, 5000u, true)); /* NOT deferred! */
	assert(__atomic_load_n(&fsm.wdog_defer_total, __ATOMIC_RELAXED) == dfr_snap);
	assert(nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_ON, false, 0xffffu, f3 + 1u) ==
	    NX_OIS_WDOG_ACT_NONE);
	assert(fsm.consec_err == 0u && fsm.fault_latched == 0u);

	/* 6. TSan concurrent burst defer + retry + sysctl reader stress (0 data races) */
	pthread_t rth;
	assert(pthread_create(&rth, NULL, tsan_w18_burst_reader, &fsm) == 0);
	uint64_t ft = fsm.wdog_next_frame;
	for (uint32_t i = 0u; i < 2000u; i++) {
		bool busy = ((i & 3u) != 3u);
		if (nx_ois_fsm_wdog_due_burst(&fsm, ft, 5000u, busy)) {
			if ((i & 7u) == 0u) nx_ois_fsm_record_wdog_retry(&fsm);
			(void)nx_ois_fsm_on_wdog_sample_ex(&fsm, true, NX_DW9784_OIS_ON, true, NX_DW9784_OIS_STILL, ft);
			ft = fsm.wdog_next_frame;
		} else {
			ft++;
		}
	}
	void *ret = NULL;
	assert(pthread_join(rth, &ret) == 0);
	assert(fsm.fault_latched == 0u && fsm.live_stat == NX_OIS_STAT_STILL);
	printf("  [C-PASS] 2J (Wave 18): 5x burst noop + bounded defer(max=%u) + non-defer strike + retry(ois_rty=%u ois_dfr=%u) + TSan 0-race\n",
	    NX_OIS_WDOG_MAX_BURST_DEFER,
	    __atomic_load_n(&fsm.wdog_retries, __ATOMIC_RELAXED),
	    __atomic_load_n(&fsm.wdog_defer_total, __ATOMIC_RELAXED));
}

static void *
tsan_w19_label_reader(void *arg)
{
	struct nx_ois_fsm *fsm = (struct nx_ois_fsm *)arg;
	uint64_t ok = 0ULL;
	for (uint32_t i = 0u; i < 40000u; i++) {
		const char *lbl = nx_ois_fsm_state_label(fsm);
		assert(lbl != NULL && lbl[0] != '\0');
		assert(strcmp(lbl, "unprobed") == 0 || strcmp(lbl, "active") == 0 ||
		    strcmp(lbl, "standby") == 0 || strcmp(lbl, "disabled") == 0 ||
		    strcmp(lbl, "fault") == 0);
		uint32_t probes = __atomic_load_n(&fsm->sessions_probed, __ATOMIC_RELAXED);
		uint32_t vsync = __atomic_load_n(&fsm->vcm_init_sync, __ATOMIC_RELAXED);
		assert(vsync <= 1u);
		ok += (uint64_t)probes + (uint64_t)vsync;
	}
	return (void *)(uintptr_t)(ok & 1ULL);
}

static void
test_2k_w19_init_prequeue_readback_and_state_labels(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	/* 1. All 5 unambiguous ois_st state labels (zero-power unprobed -> active -> standby -> disabled -> fault -> active) */
	assert(strcmp(nx_ois_fsm_state_label(NULL), "unprobed") == 0);
	nx_ois_fsm_init(&fsm, 1u);
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "unprobed") == 0);
	assert(__atomic_load_n(&fsm.sessions_probed, __ATOMIC_RELAXED) == 0u);

	sim_hw_init(&hw);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	nx_ois_fsm_record_probe(&fsm);
	assert(__atomic_load_n(&fsm.sessions_probed, __ATOMIC_RELAXED) == 1u);
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "standby") == 0);

	/* 2. Pre-queued OIS mode absorption before Frame 1 (eliminates redundant STILL -> MOVIE kick) */
	assert(nx_ois_fsm_resolve_init_abi(NULL, false, 0u, false, 0u) == REDWOOD_CAM_OIS_STILL);
	uint32_t init_abi = nx_ois_fsm_resolve_init_abi(&fsm, false, 0u, true, REDWOOD_CAM_OIS_MOVIE);
	assert(init_abi == REDWOOD_CAM_OIS_MOVIE && fsm.desired_abi == REDWOOD_CAM_OIS_MOVIE);
	assert(nx_ois_fsm_plan_transition(&fsm, init_abi, true, &plan));
	assert(plan.nops == 4u && plan.ops[2].val == NX_DW9784_OIS_MOVIE);
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE);
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "active") == 0);

	/* Subsequent pre-queue of CENTER returns CENTER without clobbering desired_abi (MOVIE) */
	assert(nx_ois_fsm_resolve_init_abi(&fsm, false, 0u, true, REDWOOD_CAM_OIS_CENTER) == REDWOOD_CAM_OIS_CENTER);
	assert(fsm.desired_abi == REDWOOD_CAM_OIS_MOVIE);
	/* Out-of-range req_abi falls back to desired_abi; sysctl disable updates enable atomically */
	assert(nx_ois_fsm_resolve_init_abi(&fsm, true, 0u, true, 99u) == REDWOOD_CAM_OIS_MOVIE);
	assert(__atomic_load_n(&fsm.enable, __ATOMIC_RELAXED) == 0u);
	/* Stop while enable=0 -> "disabled"; re-enable while stopped -> "standby" */
	nx_ois_fsm_on_stream_stop(&fsm);
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "disabled") == 0);
	nx_ois_fsm_set_enable(&fsm, 1u);
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "standby") == 0);

	/* Fault latched -> "fault" takes precedence over standby/disabled; sysctl=1 recovers */
	hw.inject_wr_nack = true;
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, true, &plan));
	assert(!sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "fault") == 0);
	hw.inject_wr_nack = false;
	uint32_t rec_abi = nx_ois_fsm_resolve_init_abi(&fsm, true, 1u, true, REDWOOD_CAM_OIS_ON);
	assert(rec_abi == REDWOOD_CAM_OIS_ON && fsm.fault_latched == 0u);
	assert(nx_ois_fsm_plan_transition(&fsm, rec_abi, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(strcmp(nx_ois_fsm_state_label(&fsm), "active") == 0);

	/* 3. DW9784 0xD013 post-walk readback evaluation (all 4 branches + clamp + NULL safety) */
	uint32_t pos = 0u;
	bool synced = false;
	uint16_t park_rb = (uint16_t)(NX_DW9784_INIT_CODE << NX_DW9784_DATA_SHIFT); /* 0x0190 */
	uint16_t target_rb = (uint16_t)(415u << NX_DW9784_DATA_SHIFT);              /* 0x033E */
	uint16_t partial_rb = (uint16_t)(312u << NX_DW9784_DATA_SHIFT);

	/* 3a: Exact readback match -> pos=415, synced=true */
	nx_dw9784_eval_init_readback(park_rb, target_rb, 415u, true, true, &pos, &synced);
	assert(pos == 415u && synced);
	/* 3b: Real-silicon static park_rb mirror (0x0190) after ACKed soft-step walk -> keep pos=415, synced=false! */
	nx_dw9784_eval_init_readback(park_rb, park_rb, 415u, true, true, &pos, &synced);
	assert(pos == 415u && !synced);
	/* 3c: Genuine partial readback (312 != park 200 != target 415) -> trust measured 312, synced=false */
	nx_dw9784_eval_init_readback(park_rb, partial_rb, 415u, true, true, &pos, &synced);
	assert(pos == 312u && !synced);
	/* 3d: Walk/read NACK -> safe fallback INIT_CODE (200), synced=false */
	nx_dw9784_eval_init_readback(park_rb, target_rb, 415u, false, false, &pos, &synced);
	assert(pos == NX_DW9784_INIT_CODE && !synced);
	/* 3e: Over-range clamp (2000 -> 1023) & NULL output pointers */
	nx_dw9784_eval_init_readback(park_rb, park_rb, 2000u, true, true, &pos, &synced);
	assert(pos == NX_DW9784_MAX_CODE && !synced);
	nx_dw9784_eval_init_readback(park_rb, target_rb, 415u, true, true, NULL, NULL);

	nx_ois_fsm_set_vcm_init_sync(NULL, true);
	nx_ois_fsm_set_vcm_init_sync(&fsm, true);
	assert(__atomic_load_n(&fsm.vcm_init_sync, __ATOMIC_RELAXED) == 1u);
	nx_ois_fsm_set_vcm_init_sync(&fsm, false);
	assert(__atomic_load_n(&fsm.vcm_init_sync, __ATOMIC_RELAXED) == 0u);

	/* 4. TSan stress: concurrent nx_ois_fsm_state_label() + probe/vcm_sync/enable/transition mutations */
	pthread_t lth;
	assert(pthread_create(&lth, NULL, tsan_w19_label_reader, &fsm) == 0);
	for (uint32_t i = 0u; i < 3000u; i++) {
		nx_ois_fsm_record_probe(&fsm);
		nx_ois_fsm_set_vcm_init_sync(&fsm, (i & 1u) != 0u);
		nx_ois_fsm_set_enable(&fsm, (i & 3u) != 0u ? 1u : 0u);
		uint32_t req = (i % 3u == 0u) ? REDWOOD_CAM_OIS_MOVIE : REDWOOD_CAM_OIS_STILL;
		if (nx_ois_fsm_plan_transition(&fsm, req, (i & 7u) == 0u, &plan) && !plan.is_noop) {
			(void)sim_hw_exec_plan(&hw, &fsm, &plan, false, (uint64_t)i + 1u);
		}
		if ((i & 15u) == 0u) {
			nx_ois_fsm_on_stream_stop(&fsm);
		}
	}
	void *lret = NULL;
	assert(pthread_join(lth, &lret) == 0);
	printf("  [C-PASS] 2K (Wave 19): 5-state ois_st labels + pre-queue MOVIE absorb + 0xD013 readback eval + TSan 0-race\n");
}

static void *
tsan_w20_switch_reader(void *arg)
{
	struct nx_ois_fsm *fsm = (struct nx_ois_fsm *)arg;
	uint64_t acc = 0ULL;
	for (uint32_t i = 0u; i < 40000u; i++) {
		acc += __atomic_load_n(&fsm->mode_switches, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->thermal_defers, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->live_stat, __ATOMIC_RELAXED);
		acc += __atomic_load_n(&fsm->ok_checks, __ATOMIC_RELAXED);
	}
	return (void *)(uintptr_t)(acc & 1ULL);
}

static void
test_2l_w20_prequeue_still_movie_thermal_cooldown_and_tsan(void)
{
	struct sim_dw9784 hw;
	struct nx_ois_fsm fsm;
	struct nx_ois_plan plan;

	/* 1. 4-sensor stock exp_delay & OIS ownership invariants */
	assert(nx_cam_sensor_exp_delay_expected(0u) == 1u); /* OV02F10 Macro N+1 */
	assert(nx_cam_sensor_exp_delay_expected(1u) == 2u); /* OV50E40 Main N+2 */
	assert(nx_cam_sensor_exp_delay_expected(2u) == 2u); /* OV16A1Q Front UDC N+2 */
	assert(nx_cam_sensor_exp_delay_expected(3u) == 2u); /* OV50D40 Ultra-Wide N+2 */
	assert(!nx_cam_sensor_supports_ois(0u) && nx_cam_sensor_supports_ois(1u) &&
	    !nx_cam_sensor_supports_ois(2u) && !nx_cam_sensor_supports_ois(3u));

	/* 2. Short-VBI OIS + VCM focus contention guard (4K60 2PD VBI = 298 us < 1200 us) */
	assert(nx_ois_fsm_short_vbi_focus_budget(true, 298u, 4u) == 0u);
	assert(nx_ois_fsm_short_vbi_focus_budget(false, 298u, 4u) == 4u);
	assert(nx_ois_fsm_short_vbi_focus_budget(true, 5000u, 4u) == 4u);

	/* 3. Pre-queued MOVIE bring-up + rapid STILL <-> MOVIE 3-frame mechanical/thermal settle */
	sim_hw_init(&hw);
	nx_ois_fsm_init(&fsm, 1u);
	nx_ois_fsm_on_stream_start(&fsm, 1u);
	nx_ois_fsm_record_probe(&fsm);
	uint32_t init_abi = nx_ois_fsm_resolve_init_abi(&fsm, false, 0u, true, REDWOOD_CAM_OIS_MOVIE);
	assert(init_abi == REDWOOD_CAM_OIS_MOVIE);
	assert(nx_ois_fsm_plan_transition(&fsm, init_abi, true, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, true, 0u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE);
	assert(__atomic_load_n(&fsm.mode_switches, __ATOMIC_RELAXED) == 0u); /* init doesn't inflate runtime switches */

	/* Runtime MOVIE -> STILL at frame 10 succeeds immediately */
	assert(!nx_ois_fsm_should_defer_runtime_switch(&fsm, REDWOOD_CAM_OIS_STILL, 10u));
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_STILL, false, &plan));
	assert(plan.nops == 2u && sim_hw_exec_plan(&hw, &fsm, &plan, false, 10u));
	assert(fsm.live_stat == NX_OIS_STAT_STILL && fsm.last_switch_frame == 10u);
	assert(__atomic_load_n(&fsm.mode_switches, __ATOMIC_RELAXED) == 1u);

	/* Immediate STILL -> MOVIE at frames 11 and 12 (< 10 + 3) MUST defer cleanly */
	assert(nx_ois_fsm_should_defer_runtime_switch(&fsm, REDWOOD_CAM_OIS_MOVIE, 11u));
	assert(nx_ois_fsm_should_defer_runtime_switch(&fsm, REDWOOD_CAM_OIS_MOVIE, 12u));
	assert(__atomic_load_n(&fsm.thermal_defers, __ATOMIC_RELAXED) == 2u);

	/* Safety CENTER ALWAYS bypasses cooldown immediately (even on frame 12!) */
	assert(!nx_ois_fsm_should_defer_runtime_switch(&fsm, REDWOOD_CAM_OIS_CENTER, 12u));

	/* Frame 13 (10 + NX_OIS_SWITCH_MIN_GAP_FRAMES) allows STILL -> MOVIE cleanly */
	assert(!nx_ois_fsm_should_defer_runtime_switch(&fsm, REDWOOD_CAM_OIS_MOVIE, 13u));
	assert(nx_ois_fsm_plan_transition(&fsm, REDWOOD_CAM_OIS_MOVIE, false, &plan));
	assert(sim_hw_exec_plan(&hw, &fsm, &plan, false, 13u));
	assert(fsm.live_stat == NX_OIS_STAT_MOVIE && __atomic_load_n(&fsm.mode_switches, __ATOMIC_RELAXED) == 2u);

	/* NULL / invalid bounds */
	assert(!nx_ois_fsm_should_defer_runtime_switch(NULL, REDWOOD_CAM_OIS_STILL, 14u));
	assert(!nx_ois_fsm_should_defer_runtime_switch(&fsm, 99u, 14u));

	/* 4. TSan stress: concurrent atomic reads of mode_switches & thermal_defers */
	pthread_t rth;
	assert(pthread_create(&rth, NULL, tsan_w20_switch_reader, &fsm) == 0);
	for (uint64_t f = 14u; f < 3014u; f++) {
		uint32_t want = (f & 1u) ? REDWOOD_CAM_OIS_STILL : REDWOOD_CAM_OIS_MOVIE;
		if (!nx_ois_fsm_should_defer_runtime_switch(&fsm, want, f)) {
			if (nx_ois_fsm_plan_transition(&fsm, want, false, &plan) && !plan.is_noop) {
				(void)sim_hw_exec_plan(&hw, &fsm, &plan, false, f);
			}
		}
	}
	void *rret = NULL;
	assert(pthread_join(rth, &rret) == 0);
	assert(__atomic_load_n(&fsm.mode_switches, __ATOMIC_RELAXED) > 500u);
	assert(__atomic_load_n(&fsm.thermal_defers, __ATOMIC_RELAXED) > 500u);
	printf("  [C-PASS] 2L (Wave 20): 4-sensor contracts + short-VBI focus cap + 3F STILL<->MOVIE cooldown(sw=%u dfr=%u) + TSan 0-race\n",
	    __atomic_load_n(&fsm.mode_switches, __ATOMIC_RELAXED),
	    __atomic_load_n(&fsm.thermal_defers, __ATOMIC_RELAXED));
}

int
main(void)
{
	test_2a_cold_start_still_closed_loop();
	test_2b_init_fault_decoupled_from_vcm();
	test_2c_mode_switches_and_center_reenable_fix();
	test_2d_runtime_sysctl_toggle_and_recovery();
	test_2e_periodic_vbi_watchdog_and_degrade();
	test_2f_stop_retention_and_50k_fuzz();
	test_2g_tsan_concurrent_stats_and_sysctl();
	test_2h_wdog_self_recovery_cooldown_and_budget();
	test_2i_factory_servo_off_standby_zero_residual();
	test_2j_w18_burst_wdog_defer_and_retry();
	test_2k_w19_init_prequeue_readback_and_state_labels();
	test_2l_w20_prequeue_still_movie_thermal_cooldown_and_tsan();
	printf("GATE2_CAM_OIS_ALL_PASS\n");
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


def gate2_dual_compiler_sanitizers(fsm_slice: str) -> None:
    compilers = find_compilers()
    print(f"=== Gate 2: Dual-Compiler ASan+LSan+UBSan & TSan ({', '.join(Path(c).name for c in compilers)}) ===")
    asan_env = os.environ.copy()
    asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    tsan_env = os.environ.copy()
    tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    with tempfile.TemporaryDirectory(prefix="cam_ois_w15_") as td:
        tdir = Path(td)
        (tdir / "sys").mkdir(exist_ok=True)
        (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")

        src_c = tdir / "test_cam_ois.c"
        src_c.write_text(
            C_HARNESS_HEAD + "\n" + fsm_slice + "\n" + C_HARNESS_TAIL,
            encoding="utf-8",
            newline="\n",
        )

        common_inc = [
            f"-I{tdir}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/dev'}",
        ]

        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            # 1. ASan + LSan + UBSan
            bin_asan = tdir / f"test_ois_asan_{idx}"
            subprocess.run(
                [
                    cc, "-std=c11", "-O2", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
                    *common_inc, str(src_c), "-lpthread", "-o", str(bin_asan),
                ],
                check=True,
            )
            res = subprocess.run([str(bin_asan)], capture_output=True, text=True, env=asan_env)
            assert res.returncode == 0 and "GATE2_CAM_OIS_ALL_PASS" in res.stdout, (
                f"[{tag} ASan+UBSan] rc={res.returncode}\n{res.stdout}\n{res.stderr}"
            )
            print(f"  [{tag} ASan+UBSan]")
            for ln in res.stdout.strip().splitlines():
                print(f"    {ln}")

            # 2. TSan
            bin_tsan = tdir / f"test_ois_tsan_{idx}"
            subprocess.run(
                [
                    cc, "-std=c11", "-O2", "-g",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    "-Wall", "-Wextra", "-Werror",
                    *common_inc, str(src_c), "-lpthread", "-o", str(bin_tsan),
                ],
                check=True,
            )
            setarch_bin = shutil.which("setarch")
            tsan_cmd = [setarch_bin, os.uname().machine, "-R", str(bin_tsan)] if setarch_bin else [str(bin_tsan)]
            res_t = subprocess.run(tsan_cmd, capture_output=True, text=True, env=tsan_env)
            assert res_t.returncode == 0 and "GATE2_CAM_OIS_ALL_PASS" in res_t.stdout, (
                f"[{tag} TSan] rc={res_t.returncode}\n{res_t.stdout}\n{res_t.stderr}"
            )
            print(f"  [{tag} TSan] PASS (0 data races)")

    print(f"  [PASS] Gate 2: {len(compilers)}/{len(compilers)} compiler(s) ASan+LSan+UBSan + TSan PASS")


def gate3_xnu_arm64e_single_tu() -> None:
    print("=== Gate 3: Real XNU-12377 arm64e Single-TU Compile (-Werror, FP_ARITH=0, 0 ___udivti3) ===")
    if not XNU_O_JSON.is_file():
        print(f"  [SKIP] XNU-12377 compile db not present ({XNU_O_JSON})")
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

    with tempfile.TemporaryDirectory(prefix="xnu_ois_tu_") as td:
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
                args.extend(["-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"])
                continue
            if a == "-I" and not inserted_inc:
                args.extend(["-I", str(ROOT / "patches/xnu-12377/added/bsd")])
                inserted_inc = True
            args.append(a)

        res = subprocess.run(args, cwd=work_dir, capture_output=True, text=True)
        if res.returncode != 0:
            print(res.stdout, file=sys.stderr)
            print(res.stderr, file=sys.stderr)
            raise AssertionError(f"XNU arm64e single-TU compile failed (rc={res.returncode})")
        assert out_o.is_file() and out_o.stat().st_size > 100000

        dis = subprocess.run([llvm_objdump, "-d", str(out_o)], check=True, capture_output=True, text=True).stdout
        fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b")
        fp_hits = fp_re.findall(dis)
        assert not fp_hits, f"FP_ARITH={len(fp_hits)} in hakios_dada_camera.o: {fp_hits[:10]}"

        nm_out = subprocess.run([llvm_nm, str(out_o)], check=True, capture_output=True, text=True).stdout
        bad_syms = [
            ln.strip()
            for ln in nm_out.splitlines()
            if any(k in ln for k in ("___udivti3", "___divti3", "___umodti3", "___modti3"))
        ]
        assert not bad_syms, f"Forbidden 128-bit division helper(s): {bad_syms}"
        assert "_sysctl_nx789j_cam_ois" in nm_out, "Missing _sysctl_nx789j_cam_ois symbol!"

        print(
            f"  [PASS] Gate 3: XNU-12377 arm64e hakios_dada_camera.o ({out_o.stat().st_size} B) "
            f"-Werror 0 err/0 warn, FP_ARITH=0, ___udivti3=0, _sysctl_nx789j_cam_ois verified"
        )


def main() -> int:
    fsm_slice = gate1_static_and_hygiene()
    gate2_dual_compiler_sanitizers(fsm_slice)
    gate3_xnu_arm64e_single_tu()
    print("ALL_CAM_OIS_W15_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
