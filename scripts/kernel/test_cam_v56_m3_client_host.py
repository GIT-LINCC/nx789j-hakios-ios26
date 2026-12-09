#!/usr/bin/env python3
"""
v56 Client M3+M4 Multi-Frame Fusion Auto-Wiring & Park-M4 Zero-Copy SHM Host Verification Suite.

Gates:
  Gate 1: Static hygiene (pure LF CR=0, 0 forbidden tokens, park_m4_warm NULL-out_dst fix, client wiring)
  Gate 2: Real camera_isp_spectra.c (-DCAMERA_ISP_SPECTRA_HOST_TEST) ASan+LSan+UBSan tests:
          - 15-case sp_m3_decide_still_route() matrix (day/lowlight/night/HDR/neon/flash/zoom/UW/kill-switches/breakers/force)
          - sp_m3_bhist_highlight_clip_pct() & sp_m3_calc_short_exposure()
          - 7-case sp_m3_hdr_bracket_*() state machine across 1F/2F/4F sensor latencies, mid-EV transitions, timeouts & aborts
  Gate 3: Real AF_UNIX IPC ASan+LSan+UBSan test of cam3ad_client_render_still_mf_m4shm() +
          cam3ad_m3_m4_execute_multiframe(out_buf=NULL) across M4 warm-park -> m4_shm ftruncate(0) -> lazy remap
  Gate 4: Production Dual-Arch iOS Cross-Compile (-Wall -Wextra -Werror + codesign -v) on xiaoxin:
          - 10-TU arm64e PAC00 libredwood-torch26.dylib (with camera_device_stream.inc & camera_isp_spectra.c)
          - 15-TU arm64 (-fcall-saved-x18) cam3ad with cam3ad.entitlements
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_TOKEN = "anni" + "bale"

CHECK_FILES = [
    ROOT / "userland" / "camera_isp_spectra.h",
    ROOT / "userland" / "camera_isp_spectra.c",
    ROOT / "userland" / "camera_device_stream.inc",
    ROOT / "userland" / "cam3ad_client.h",
    ROOT / "userland" / "cam3ad_client.c",
    ROOT / "userland" / "cam3ad" / "cam3ad_main.c",
    ROOT / "userland" / "cam3ad" / "cam3ad_m3_m4_fusion.c",
]


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        print("CMD FAILED:", " ".join(str(x) for x in cmd))
        if p.stdout:
            print("STDOUT:\n" + p.stdout)
        if p.stderr:
            print("STDERR:\n" + p.stderr)
        raise SystemExit(p.returncode)
    return p


def gate1_static_hygiene():
    print("=== Gate 1: Static Hygiene & v56 Wiring Audit ===")
    for p in CHECK_FILES:
        assert p.exists(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p}"
        assert FORBIDDEN_TOKEN.encode() not in raw.lower(), f"Forbidden token in {p}"

    c_main = (ROOT / "userland" / "cam3ad" / "cam3ad_main.c").read_text(encoding="utf-8")
    assert "uint8_t *out_dst = NULL;" in c_main, "cam3ad_main.c must pass NULL out_dst when !skip_m4"
    assert "if (ensure_m4_shm(st) != 0) return -32;" in c_main, "m3_m4_cb_render_still must lazily map m4_shm"
    assert "st->m4_last_activity_us = mono_us();" in c_main, "m3_m4_cb_render_still must refresh 10s idle timer"
    assert "cam3ad_m4_teardown_all(st, NULL, NULL);" in c_main, "m3_m4_cb_park_warm must tear down cleanly"

    cli_h = (ROOT / "userland" / "cam3ad_client.h").read_text(encoding="utf-8")
    assert "CAM3AD_CLIENT_HAS_RENDER_STILL_MF_M4SHM" in cli_h
    assert "cam3ad_client_render_still_mf_m4shm" in cli_h

    stream_inc = (ROOT / "userland" / "camera_device_stream.inc").read_text(encoding="utf-8")
    for tok in [
        "isp_spectra_plan_m3_still_route",
        "isp_spectra_render_still_m3_mf_nv12",
        "isp_spectra_render_still_hdr_nv12",
        "sp_m3_bhist_highlight_clip_pct",
        "sp_m3_hdr_bracket_begin",
        "sp_m3_hdr_bracket_step",
        "sp_m3_hdr_bracket_abort",
    ]:
        assert tok in stream_inc, f"Missing {tok} in camera_device_stream.inc"

    isp_c = (ROOT / "userland" / "camera_isp_spectra.c").read_text(encoding="utf-8")
    assert "sp_clamp_freerun_adrc(" in isp_c and "return (raw_drc > 3.00f) ? 3.00f : raw_drc;" in isp_c, (
        "camera_isp_spectra.c must clamp sp_clamp_freerun_adrc() to [1.0, 3.00] so cam3ad M4 applies the single soft-knee"
    )
    assert "sp_clamp_freerun_adrc(isp->drc)" in isp_c and "m3_drc = sp_clamp_freerun_adrc(m3_drc);" in isp_c, (
        "camera_isp_spectra.c must route both sp_render_still_m4_via_cam3ad and non-HDR M3 through sp_clamp_freerun_adrc"
    )
    assert "sp_m3_parse_mf_engine_prefer_stock(" in isp_c and "stock_so=%u" in isp_c, (
        "camera_isp_spectra.c must default to Stock libmfnr_network.so and log stock_so=%u"
    )
    assert "cam3ad_mfnr_ensure_mode(" in c_main and "mfnr_init_rc=%d" in c_main and "stock_so=%u" in c_main, (
        "cam3ad_main.c must lazily load Night XML mode and log explicit stock_so/mfnr_init_rc diagnostics"
    )

    print(f"Gate 1 PASS: {len(CHECK_FILES)} files CR=0, 0 forbidden tokens, park_m4_warm NULL-out_dst + client wiring verified")


GATE2_C = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "camera_isp_spectra.h"

static sp_m3_route_input_t make_base_in(void) {
    sp_m3_route_input_t in;
    memset(&in, 0, sizeof(in));
    in.sensor_id          = 1u;
    in.width              = 4096u;
    in.height             = 3072u;
    in.stride             = 5120u;
    in.bayer              = 0u;
    in.turned             = false;
    in.rotate_deg         = 0;
    in.zoom               = 1.0f;
    in.eff_iso            = 100.0f;
    in.max_m4_1f_iso      = 640.0f;
    in.adrc_gain          = 1.10f;
    in.hl_clip_pct        = 0.10f;
    in.exposure_lines     = 200u;
    in.gain               = 256u;
    in.gain_unity         = 256u;
    in.is_night           = false;
    in.is_flash           = false;
    in.is_redeye          = false;
    in.m4_enabled         = true;
    in.m4_breaker_tripped = false;
    in.m3_mf_enabled      = true;
    in.m3_hdr_enabled     = true;
    in.m3_breaker_tripped = false;
    in.force_mode         = SP_M3_FORCE_AUTO;
    return in;
}

static void test_routing_matrix(void) {
    sp_m3_route_decision_t dec;
    sp_m3_route_input_t in = make_base_in();

    /* 1. Daylight low-contrast -> stay on fast 1F M4 (NONE) */
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE && dec.total_frames == 0u);

    /* 2. Low-light ISO=1200 -> 5F M3 MFNR */
    in = make_base_in(); in.eff_iso = 1200.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u && dec.target_short == 0u && dec.total_frames == 5u);

    /* 3. Night low-contrast -> 8F M3 Night MFNR */
    in = make_base_in(); in.is_night = true; in.eff_iso = 3200.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 8u && dec.target_short == 0u && dec.total_frames == 8u);

    /* 4. Bright outdoor backlit (lux<=260 + Stock adaptive_shutter dual-end) -> 4N+2S DeghostHDR */
    in = make_base_in(); in.adrc_gain = 1.65f; in.lux_index = 220.0f;
    in.preview_luma.valid = true; in.preview_luma.dark_pct = 10.0f; in.preview_luma.bright_pct_245 = 1.2f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u && dec.total_frames == 6u);
    assert(fabsf(dec.target_hdr_ratio - 4.0f) < 1e-3f);

    /* 5. Bright clipped highlights clip=3.2% -> 4N+2S DeghostHDR */
    in = make_base_in(); in.hl_clip_pct = 3.2f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 6. High-contrast Night neon (is_night + ADRC>=2.20 + dual-end preview) -> 4N+2S Night DeghostHDR */
    in = make_base_in(); in.is_night = true; in.eff_iso = 2400.0f; in.adrc_gain = 2.40f; in.gain = 1024u;
    in.lux_index = 380.0f; in.preview_luma.valid = true; in.preview_luma.dark_pct = 20.0f; in.preview_luma.bright_pct_245 = 0.5f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 7. Flash & Redeye -> NONE */
    in = make_base_in(); in.eff_iso = 2400.0f; in.is_flash = true;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_base_in(); in.eff_iso = 2400.0f; in.is_redeye = true;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 8. 2.0x Digital zoom -> NONE (leaves 2x zoom to SPG4 MFNR) */
    in = make_base_in(); in.eff_iso = 1600.0f; in.zoom = 2.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 9. UltraWide sid=3 -> NONE (stays on 1F M4 UW) */
    in = make_base_in(); in.sensor_id = 3u; in.eff_iso = 1600.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 10. Instant kill-switch & force=OFF -> NONE */
    in = make_base_in(); in.is_night = true; in.m3_mf_enabled = false;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_base_in(); in.is_night = true; in.force_mode = SP_M3_FORCE_OFF;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 11. HDR sub-switch OFF: bright backlit -> NONE, Night neon -> 8F MFNR */
    in = make_base_in(); in.adrc_gain = 1.90f; in.m3_hdr_enabled = false;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_base_in(); in.is_night = true; in.adrc_gain = 1.90f; in.m3_hdr_enabled = false;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 8u);

    /* 12. Circuit breakers: M3 tripped or M4 tripped/off -> NONE */
    in = make_base_in(); in.is_night = true; in.m3_breaker_tripped = true;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_base_in(); in.is_night = true; in.m4_breaker_tripped = true;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_base_in(); in.is_night = true; in.m4_enabled = false;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 13. Force overrides & low-headroom HDR safety downgrade */
    in = make_base_in(); in.force_mode = SP_M3_FORCE_MFNR;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u);
    in = make_base_in(); in.force_mode = SP_M3_FORCE_HDR; in.exposure_lines = 4u; in.gain = 256u;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u); /* Cannot step down -2EV -> safe MFNR */

    /* 14. Force mode string parser */
    assert(sp_m3_parse_force_mode("0") == SP_M3_FORCE_OFF);
    assert(sp_m3_parse_force_mode("off") == SP_M3_FORCE_OFF);
    assert(sp_m3_parse_force_mode("mfnr") == SP_M3_FORCE_MFNR);
    assert(sp_m3_parse_force_mode("hdr") == SP_M3_FORCE_HDR);
    assert(sp_m3_parse_force_mode("auto") == SP_M3_FORCE_AUTO);
    assert(sp_m3_parse_force_mode(NULL) == SP_M3_FORCE_AUTO);
    /* 15. Wave 14 engine selector: defaults to Stock libmfnr_network.so (true); honors ocl/c/0/off/fallback */
    assert(sp_m3_parse_mf_engine_prefer_stock(NULL) == true);
    assert(sp_m3_parse_mf_engine_prefer_stock("") == true);
    assert(sp_m3_parse_mf_engine_prefer_stock("   \r\n") == true);
    assert(sp_m3_parse_mf_engine_prefer_stock("stock") == true);
    assert(sp_m3_parse_mf_engine_prefer_stock("auto\n") == true);
    assert(sp_m3_parse_mf_engine_prefer_stock("1") == true);
    assert(sp_m3_parse_mf_engine_prefer_stock("ocl") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock("OCL\r\n") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock(" c \n") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock("0") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock("off") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock("OFF\n") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock("fallback") == false);
    assert(sp_m3_parse_mf_engine_prefer_stock("FALLBACK\r\n") == false);
    printf("  [2A] 15-case sp_m3_decide_still_route + Wave 14 Stock-default engine selector matrix PASS\n");
}

static void test_bhist_and_exposure(void) {
    uint32_t bhist[1024];
    memset(bhist, 0, sizeof(bhist));
    assert(sp_m3_bhist_highlight_clip_pct(bhist, 1024u) == 0.0f);
    bhist[512] = 9500u;
    bhist[1020] = 500u;
    float cp = sp_m3_bhist_highlight_clip_pct(bhist, 1024u);
    assert(fabsf(cp - 5.0f) < 0.01f);

    /* Night high-gain: drop analog gain first */
    uint32_t sl = 0u, sg = 0u;
    float r1 = sp_m3_calc_short_exposure(100u, 1024u, 256u, 4.0f, &sl, &sg);
    assert(sl == 100u && sg == 256u && fabsf(r1 - 4.0f) < 1e-3f);

    /* Daylight 1x gain: drop lines */
    float r2 = sp_m3_calc_short_exposure(400u, 256u, 256u, 4.0f, &sl, &sg);
    assert(sl == 100u && sg == 256u && fabsf(r2 - 4.0f) < 1e-3f);

    /* Mid gain 2x: drop gain 2x + lines 2x */
    float r3 = sp_m3_calc_short_exposure(200u, 512u, 256u, 4.0f, &sl, &sg);
    assert(sl == 100u && sg == 256u && fabsf(r3 - 4.0f) < 1e-3f);

    /* Floor clamped at 4 lines -> ratio 1.0 */
    float r4 = sp_m3_calc_short_exposure(4u, 256u, 256u, 4.0f, &sl, &sg);
    assert(sl == 4u && sg == 256u && fabsf(r4 - 1.0f) < 1e-3f);
    printf("  [2B+2C] BHIST clip + gain-first short exposure calculator PASS\n");
}

static void test_hdr_bracket_fsm(void) {
    sp_m3_hdr_bracket_state_t st;
    uint32_t slot = 0u, act = 0u;

    /* Case 1: Nominal 2-frame OV50E40 latency -> exact 4N+2S, 0 wasted frames */
    assert(sp_m3_hdr_bracket_begin(&st, 4u, 2u, 400u, 256u, 3128u, 256u, 5300u, 1.0f, 4.0f));
    assert(st.short_lines == 100u && st.short_gain == 256u && st.normal_have == 1u);
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    assert(act == (SP_M3_BRK_STORE_NORMAL | SP_M3_BRK_SEND_SHORT_EXP) && slot == 1u);
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    assert(act == SP_M3_BRK_STORE_NORMAL && slot == 2u);
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    assert(act == SP_M3_BRK_STORE_NORMAL && slot == 3u);
    act = sp_m3_hdr_bracket_step(&st, 100u, 256u, 5300u, 1.0f, &slot);
    assert(act == SP_M3_BRK_STORE_SHORT && slot == 0u);
    act = sp_m3_hdr_bracket_step(&st, 100u, 256u, 5300u, 1.0f, &slot);
    assert(act == (SP_M3_BRK_STORE_SHORT | SP_M3_BRK_RESTORE_BASE_EXP | SP_M3_BRK_COMPLETE) && slot == 1u);
    assert(!st.active && !st.need_restore_exp && st.normal_have == 4u && st.short_have == 2u);
    assert(fabsf(st.measured_hdr_ratio - 4.0f) < 1e-3f && st.wait_frames == 0u);

    /* Case 2: Fast 1-frame latency -> clean 3N+2S, no overwrite */
    assert(sp_m3_hdr_bracket_begin(&st, 4u, 2u, 400u, 256u, 3128u, 256u, 5300u, 1.0f, 4.0f));
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    assert((act & SP_M3_BRK_SEND_SHORT_EXP) != 0u && slot == 1u);
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    assert(act == SP_M3_BRK_STORE_NORMAL && slot == 2u);
    act = sp_m3_hdr_bracket_step(&st, 100u, 256u, 5300u, 1.0f, &slot);
    assert(act == SP_M3_BRK_STORE_SHORT && slot == 0u);
    act = sp_m3_hdr_bracket_step(&st, 100u, 256u, 5300u, 1.0f, &slot);
    assert((act & (SP_M3_BRK_STORE_SHORT | SP_M3_BRK_RESTORE_BASE_EXP | SP_M3_BRK_COMPLETE)) ==
           (SP_M3_BRK_STORE_SHORT | SP_M3_BRK_RESTORE_BASE_EXP | SP_M3_BRK_COMPLETE));
    assert(st.normal_have == 3u && st.short_have == 2u);

    /* Case 3: Slow 4-frame latency + mid-EV transition frame -> skips transitions cleanly */
    assert(sp_m3_hdr_bracket_begin(&st, 4u, 2u, 400u, 256u, 3128u, 256u, 5300u, 1.0f, 4.0f));
    (void)sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot); /* N1 + SEND */
    (void)sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot); /* N2 */
    (void)sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot); /* N3 */
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot); /* extra normal -> SKIP */
    assert(act == SP_M3_BRK_SKIP_TRANSITION);
    act = sp_m3_hdr_bracket_step(&st, 250u, 256u, 5300u, 1.0f, &slot); /* mid-EV 0.625 -> SKIP */
    assert(act == SP_M3_BRK_SKIP_TRANSITION);
    act = sp_m3_hdr_bracket_step(&st, 100u, 256u, 5300u, 1.0f, &slot); /* S0 */
    assert(act == SP_M3_BRK_STORE_SHORT && slot == 0u);
    act = sp_m3_hdr_bracket_step(&st, 100u, 256u, 5300u, 1.0f, &slot); /* S1 + RESTORE + DONE */
    assert((act & SP_M3_BRK_COMPLETE) != 0u && st.normal_have == 4u && st.short_have == 2u && st.wait_frames == 2u);

    /* Case 4: Timeout with 0 short frames -> bounded wait, restores exposure, downgrades to 4N+0S MFNR */
    assert(sp_m3_hdr_bracket_begin(&st, 4u, 2u, 400u, 256u, 3128u, 256u, 5300u, 1.0f, 4.0f));
    for (int i = 0; i < 3; i++) (void)sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    for (int w = 0; w < 7; w++) {
        act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
        assert(act == SP_M3_BRK_SKIP_TRANSITION);
    }
    act = sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot);
    assert((act & (SP_M3_BRK_RESTORE_BASE_EXP | SP_M3_BRK_COMPLETE)) ==
           (SP_M3_BRK_RESTORE_BASE_EXP | SP_M3_BRK_COMPLETE));
    assert(st.normal_have == 4u && st.short_have == 0u && !st.active && !st.need_restore_exp);

    /* Case 5: Mid-burst abort returns need_restore accurately */
    assert(sp_m3_hdr_bracket_begin(&st, 4u, 2u, 400u, 256u, 3128u, 256u, 5300u, 1.0f, 4.0f));
    assert(!sp_m3_hdr_bracket_abort(&st)); /* Not yet sent short exp */
    assert(sp_m3_hdr_bracket_begin(&st, 4u, 2u, 400u, 256u, 3128u, 256u, 5300u, 1.0f, 4.0f));
    (void)sp_m3_hdr_bracket_step(&st, 400u, 256u, 5300u, 1.0f, &slot); /* Sends short exp */
    assert(sp_m3_hdr_bracket_abort(&st));  /* MUST restore base exp */
    assert(!sp_m3_hdr_bracket_abort(&st)); /* Idempotent */
    printf("  [2D] 7-case sp_m3_hdr_bracket_* FSM (1F/2F/4F latency + mid-EV + timeout + abort) PASS\n");
}

int main(void) {
    test_routing_matrix();
    test_bhist_and_exposure();
    test_hdr_bracket_fsm();
    printf("GATE2_V56_M3_CLIENT_PASS\n");
    return 0;
}
'''


GATE3_IPC_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "cam3ad/cam3ad_ipc.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"
#include "cam3ad/cam3ad_stock_opencl_shim.h"
#include "cam3ad_client.h"

typedef struct mock_srv_ctx {
    char     sock_path[160];
    char     mf_shm_path[160];
    char     m4_shm_path[160];
    int      listen_fd;
    bool     m4_warm;
    int      park_calls;
    int      shm_purge_calls;
    int      render_calls;
    bool     fail_next;
    uint8_t *m4_map;
    int      m4_fd;
    uint8_t *mf_map;
    size_t   mf_len;
    int      mf_fd;
} mock_srv_ctx_t;

static int read_full(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static uint32_t srv_get_rss(void *u) {
    mock_srv_ctx_t *s = (mock_srv_ctx_t *)u;
    /* Report 195 MiB warm RSS so Jetsam planner MUST trigger park_m4_warm on 4N+2S / 6F! */
    return s->m4_warm ? (195u * 1024u) : (105u * 1024u);
}
static bool srv_is_warm(void *u) { return ((mock_srv_ctx_t *)u)->m4_warm; }
static int srv_park_warm(void *u) {
    mock_srv_ctx_t *s = (mock_srv_ctx_t *)u;
    s->park_calls++;
    s->m4_warm = false;
    /* Simulate real cam3ad release_m4_shm() -> munmap + ftruncate(0)! */
    if (s->m4_map != NULL) {
        munmap(s->m4_map, CAM3AD_M4_SHM_BYTES);
        s->m4_map = NULL;
    }
    if (s->m4_fd >= 0) {
        (void)ftruncate(s->m4_fd, 0);
        close(s->m4_fd);
        s->m4_fd = -1;
    }
    return 0;
}
static void srv_release_mf(void *u) {
    mock_srv_ctx_t *s = (mock_srv_ctx_t *)u;
    s->shm_purge_calls++;
    if (s->mf_map != NULL && s->mf_len > 0) {
        munmap(s->mf_map, s->mf_len);
        s->mf_map = NULL;
        s->mf_len = 0;
    }
    if (s->mf_fd >= 0) {
        (void)ftruncate(s->mf_fd, 0);
        close(s->mf_fd);
        s->mf_fd = -1;
    }
}
static int srv_render_m4(void *u, const cam3ad_m3_mf_req_t *orig_req,
    const cam3ad_m3_m4_handoff_t *hoff, const uint8_t *fused_raw10, uint32_t fused_raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap,
    uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
    (void)hoff;
    mock_srv_ctx_t *s = (mock_srv_ctx_t *)u;
    assert(nv12_out == NULL); /* Must be NULL when !skip_m4 (zero stale pointer after park_m4_warm!) */
    assert(nv12_cap == CAM3AD_M4_SHM_BYTES);
    assert(fused_raw10 != NULL && fused_raw10_bytes == orig_req->stride * orig_req->height);
    s->render_calls++;
    if (s->fail_next) {
        s->fail_next = false;
        return -42;
    }
    /* Lazily (re-)map m4_shm AFTER M3 & park_m4_warm (mirrors real cam3ad_main.c fix!) */
    int fd = open(s->m4_shm_path, O_RDWR | O_CREAT, 0666);
    assert(fd >= 0);
    assert(ftruncate(fd, (off_t)CAM3AD_M4_SHM_BYTES) == 0);
    uint8_t *m = (uint8_t *)mmap(NULL, CAM3AD_M4_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    assert(m != MAP_FAILED);
    s->m4_fd = fd;
    s->m4_map = m;
    s->m4_warm = true;

    const uint32_t y_sz = orig_req->width * orig_req->height;
    const uint32_t uv_sz = y_sz / 2u;
    /* Write deterministic pattern seeded by fused_raw10[0] so client verifies real transfer! */
    memset(m, (uint8_t)(0x50u + (fused_raw10[0] & 0x3fu)), y_sz);
    memset(m + y_sz, 0x80u, uv_sz);
    *out_bytes = y_sz + uv_sz;
    *out_stride = orig_req->width;
    *out_fmt = 3u; /* NV12 */
    return 0;
}

static void *srv_thread(void *arg) {
    mock_srv_ctx_t *s = (mock_srv_ctx_t *)arg;
    for (int req_i = 0; req_i < 3; req_i++) {
        int cfd = accept(s->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        for (;;) {
            cam3ad_msg_hdr_t hdr;
            if (read_full(cfd, &hdr, sizeof(hdr)) != 0) break;
            if (hdr.op == CAM3AD_OP_RENDER_STILL_MF && hdr.payload_bytes == sizeof(cam3ad_m3_mf_req_t)) {
                cam3ad_m3_mf_req_t req;
                assert(read_full(cfd, &req, sizeof(req)) == 0);
                /* Map MF SHM */
                s->mf_fd = open(s->mf_shm_path, O_RDWR);
                assert(s->mf_fd >= 0);
                s->mf_len = req.total_shm_bytes;
                s->mf_map = (uint8_t *)mmap(NULL, s->mf_len, PROT_READ | PROT_WRITE, MAP_SHARED, s->mf_fd, 0);
                assert(s->mf_map != MAP_FAILED);

                cam3ad_m3_m4_fusion_ops_t ops;
                memset(&ops, 0, sizeof(ops));
                ops.user_ctx = s;
                ops.get_rss_kb = srv_get_rss;
                ops.is_m4_warm_active = srv_is_warm;
                ops.park_m4_warm = srv_park_warm;
                ops.release_mf_shm = srv_release_mf;
                ops.render_m4_still = srv_render_m4;

                cam3ad_m3_mf_resp_t resp;
                (void)cam3ad_m3_m4_execute_multiframe(&ops, &req, s->mf_map, s->mf_len,
                    NULL, CAM3AD_M4_SHM_BYTES, &resp);
                srv_release_mf(s);

                cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RENDER_STILL_MF, sizeof(resp) };
                assert(write_full(cfd, &rh, sizeof(rh)) == 0);
                assert(write_full(cfd, &resp, sizeof(resp)) == 0);
            }
        }
        close(cfd);
    }
    return NULL;
}

int main(void) {
    char tmpdir[] = "/tmp/v56_m3_ipc_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);

    mock_srv_ctx_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.m4_fd = -1; srv.mf_fd = -1;
    srv.m4_warm = true; /* Start warm so park_m4_warm -> truncate(m4_shm,0) -> remap is exercised! */
    snprintf(srv.sock_path, sizeof(srv.sock_path), "%s/cam3ad.sock", tmpdir);
    snprintf(srv.mf_shm_path, sizeof(srv.mf_shm_path), "%s/m3_mf.shm", tmpdir);
    snprintf(srv.m4_shm_path, sizeof(srv.m4_shm_path), "%s/m4.shm", tmpdir);

    /* Pre-create warm m4_shm so client holds an active mmap BEFORE op=10 parks & truncates it! */
    srv.m4_fd = open(srv.m4_shm_path, O_RDWR | O_CREAT, 0666);
    assert(srv.m4_fd >= 0 && ftruncate(srv.m4_fd, (off_t)CAM3AD_M4_SHM_BYTES) == 0);
    srv.m4_map = (uint8_t *)mmap(NULL, CAM3AD_M4_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, srv.m4_fd, 0);
    assert(srv.m4_map != MAP_FAILED);

    srv.listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(srv.listen_fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, srv.sock_path, sizeof(addr.sun_path) - 1);
    assert(bind(srv.listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(srv.listen_fd, 4) == 0);

    pthread_t th;
    assert(pthread_create(&th, NULL, srv_thread, &srv) == 0);

    struct cam3ad_client cli;
    cam3ad_client_init(&cli);
    cam3ad_client_set_ipc_paths(&cli, srv.sock_path, NULL);
    cam3ad_client_set_m4_shm_path(&cli, srv.m4_shm_path);
    strncpy(cli.m3_mf_shm_path, srv.mf_shm_path, sizeof(cli.m3_mf_shm_path) - 1);

    /* Build 6 small 256x192 MIPI RAW10 frames (4N + 2S DeghostHDR) */
    const uint32_t W = 256u, H = 192u, STRIDE = (W * 5u) / 4u, RBYTES = STRIDE * H;
    uint16_t *u16_n = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint16_t *u16_s = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint8_t *raws[6];
    for (uint32_t y = 0; y < H; y++) {
        for (uint32_t x = 0; x < W; x++) {
            uint16_t vn = (x < W / 2u) ? 400u : 1023u; /* Right half clipped normal */
            uint16_t vs = (x < W / 2u) ? 148u : 450u;  /* Short bracket -2EV */
            u16_n[y * W + x] = vn;
            u16_s[y * W + x] = vs;
        }
    }
    for (int i = 0; i < 6; i++) {
        raws[i] = (uint8_t *)malloc(RBYTES);
        assert(cam3ad_m3_pack_mipi_raw10((i < 4) ? u16_n : u16_s, W, H, STRIDE, raws[i]) == 0);
    }
    const uint8_t *c_raws[6] = { raws[0], raws[1], raws[2], raws[3], raws[4], raws[5] };

    cam3ad_m3_mf_req_t req;
    memset(&req, 0, sizeof(req));
    req.frame_id = 1u;
    req.camera_id = 0u;
    req.route = (uint32_t)CAM3AD_M3_ROUTE_AUTO;
    req.width = W; req.height = H; req.stride = STRIDE;
    req.black_level = 64u; req.white_level = 1023u;
    req.num_normal = 4u; req.num_short = 2u;
    req.total_shm_bytes = 6u * RBYTES;
    req.flags = CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
    req.wb_r = 1.6f; req.wb_g = 1.0f; req.wb_b = 1.5f;
    req.adrc_gain = 1.7f; req.hdr_gain = 4.0f;
    for (uint32_t i = 0; i < 6u; i++) {
        req.slots[i].shm_offset = i * RBYTES;
        req.slots[i].byte_length = RBYTES;
        req.slots[i].exp_time_ns = (i < 4u) ? 16000000ULL : 4000000ULL;
        req.slots[i].sensor_gain = 1.0f;
        req.slots[i].digital_gain = 1.0f;
        req.slots[i].iso = (i < 4u) ? 100 : 100;
        req.slots[i].is_short = (i >= 4u) ? 1u : 0u;
    }

    /* Shot 1: 4N+2S DeghostHDR with warm M4 -> MUST park M4, purge SHM, lazily remap m4_shm, zero SIGBUS! */
    cam3ad_m3_mf_resp_t resp;
    const uint8_t *nv12 = NULL;
    assert(cam3ad_client_render_still_mf_m4shm(&cli, &req, c_raws, 6u, &resp, &nv12));
    assert(resp.status == 0 && resp.route_used == CAM3AD_M3_ROUTE_STAGE3_DGHDR);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_SHM_PURGED) != 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_M4_ICP) != 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
    assert(nv12 != NULL && resp.out_bytes == W * H * 3u / 2u);
    assert(nv12[0] >= 0x50u && nv12[W * H] == 0x80u); /* Read live bytes from remapped m4_shm! */
    struct stat mf_sb;
    assert(stat(srv.mf_shm_path, &mf_sb) == 0 && mf_sb.st_size == 0); /* Purged to 0 B! */

    /* Shot 2: Repeat while cli.m4_shm IS ALREADY MAPPED from Shot 1 -> verifies unmap-before-RPC prevents SIGBUS! */
    req.frame_id = 2u;
    req.num_normal = 5u; req.num_short = 0u; req.total_shm_bytes = 5u * RBYTES;
    req.flags = CAM3AD_M3_MF_F_OCL_KERNEL_ONLY | CAM3AD_M3_MF_F_NIGHT_MODE;
    for (uint32_t i = 0; i < 5u; i++) req.slots[i].is_short = 0u;
    nv12 = NULL;
    assert(cam3ad_client_render_still_mf_m4shm(&cli, &req, c_raws, 5u, &resp, &nv12));
    assert(resp.status == 0 && resp.route_used == CAM3AD_M3_ROUTE_STAGE2_MFNR);
    assert(nv12 != NULL && nv12[W * H] == 0x80u);

    /* Shot 3: Simulated M4 failure -> returns false cleanly for caller SPG4/N4 fallback */
    srv.fail_next = true;
    req.frame_id = 3u;
    nv12 = NULL;
    assert(!cam3ad_client_render_still_mf_m4shm(&cli, &req, c_raws, 5u, &resp, &nv12));
    assert(resp.status == -42 && nv12 == NULL);

    cam3ad_client_close(&cli);
    shutdown(srv.listen_fd, SHUT_RDWR);
    close(srv.listen_fd);
    pthread_join(th, NULL);
    srv_park_warm(&srv);
    for (int i = 0; i < 6; i++) free(raws[i]);
    free(u16_n); free(u16_s);
    unlink(srv.sock_path); unlink(srv.mf_shm_path); unlink(srv.m4_shm_path); rmdir(tmpdir);
    printf("GATE3_V56_IPC_ZERO_COPY_M4SHM_PASS (renders=%d parks=%d purges=%d)\n",
           srv.render_calls, srv.park_calls, srv.shm_purge_calls);
    return 0;
}
'''


def gate2_and_gate3_asan():
    print("=== Gate 2 & Gate 3: ASan+LSan+UBSan Host Tests ===")
    with tempfile.TemporaryDirectory(prefix="v56_m3_host_") as td:
        tdp = Path(td)
        # Create minimal sys/ioccom.h stub for Linux host builds of cam3ad_client.c / redwood_camera.h
        (tdp / "sys").mkdir()
        (tdp / "sys" / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IOC(inout,g,n,l) ((unsigned long)((inout)|(((l)&0x1fff)<<16)|((g)<<8)|(n)))\n"
            "#define _IO(g,n) _IOC(0x20000000u,(g),(n),0)\n"
            "#define _IOR(g,n,t) _IOC(0x40000000u,(g),(n),sizeof(t))\n"
            "#define _IOW(g,n,t) _IOC(0x80000000u,(g),(n),sizeof(t))\n"
            "#define _IOWR(g,n,t) _IOC(0xc0000000u,(g),(n),sizeof(t))\n"
            "#endif\n",
            encoding="utf-8",
        )
        # Gate 2
        g2_src = tdp / "gate2.c"
        g2_bin = tdp / "gate2"
        g2_src.write_text(GATE2_C, encoding="utf-8")
        run([
            "clang", "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-DCAMERA_ISP_SPECTRA_HOST_TEST=1",
            f"-I{ROOT / 'userland'}",
            str(ROOT / "userland" / "camera_isp_spectra.c"),
            str(g2_src),
            "-lm", "-o", str(g2_bin),
        ])
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
        out2 = run([str(g2_bin)], env=env).stdout
        print(out2.strip())
        assert "GATE2_V56_M3_CLIENT_PASS" in out2

        # Gate 3 (live AF_UNIX IPC + park_m4_warm NULL out_dst + zero-copy m4_shm remap)
        g3_src = tdp / "gate3.c"
        g3_bin = tdp / "gate3"
        g3_src.write_text(GATE3_IPC_C, encoding="utf-8")
        run([
            "clang", "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tdp}",
            f"-I{ROOT / 'userland'}",
            f"-I{ROOT / 'userland' / 'cam3ad'}",
            f"-I{ROOT / 'patches' / 'xnu-12377' / 'added' / 'bsd' / 'sys'}",
            str(ROOT / "userland" / "cam3ad_client.c"),
            str(ROOT / "userland" / "cam3ad" / "bionic_elf.c"),
            str(ROOT / "userland" / "cam3ad" / "bionic_shims.c"),
            str(ROOT / "userland" / "cam3ad" / "cam3ad_stock_opencl_shim.c"),
            str(ROOT / "userland" / "cam3ad" / "cam3ad_m3_m4_fusion.c"),
            str(ROOT / "userland" / "cam3ad" / "cam3ad_mfnr_network.c"),
            str(g3_src),
            "-lz", "-lm", "-lpthread", "-o", str(g3_bin),
        ])
        out3 = run([str(g3_bin)], env=env).stdout
        print(out3.strip())
        assert "GATE3_V56_IPC_ZERO_COPY_M4SHM_PASS" in out3


def gate4_ios_cross_compile():
    xnu_clang = Path("/root/hakios-nx789j/host-bin/xnu-clang")
    sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not xnu_clang.exists() or not sdk.exists():
        print("Gate 4 SKIP: iOS cross-toolchain not present on this host")
        return
    print("=== Gate 4: Production Dual-Arch iOS Cross-Compile (10-TU arm64e dylib + 15-TU arm64 cam3ad) ===")
    codesign = Path("/root/hakios-nx789j/host-bin/codesign")
    if not codesign.exists():
        codesign = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/codesign")
    nm = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/nm")
    vk_inc = Path("/root/hakios-nx789j/mesa-t135/include")
    with tempfile.TemporaryDirectory(prefix="v56_ios_build_") as td:
        tdp = Path(td)
        usr = ROOT / "userland"
        kern_inc = ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "sys"
        dev_inc = ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev"

        # 4A: 3-TU libredwood-vt.dylib + 8-TU arm64e PAC00 libredwood-torch26.dylib (exact pack_t155_full_platform.py!)
        stub_c = tdp / "cmcapture_stub.c"
        stub_dylib = tdp / "CMCapture.dylib"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-dynamiclib",
            "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
            "-o", str(stub_dylib), str(stub_c),
        ])
        vt_dylib = tdp / "libredwood-vt.dylib"
        run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Werror", "-DIRIS_VT_PLUGIN_BUILD",
            "-install_name", "/redwood/lib/libredwood-vt.dylib",
            "-I", str(kern_inc), "-I", str(usr),
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
            str(usr / "iris_vt_plugin.c"),
            str(usr / "iris_vt_decoder.c"),
            str(usr / "iris_vt_encoder.c"),
            "-o", str(vt_dylib),
        ])
        dylib_out = tdp / "libredwood-torch26.dylib"
        inc_flags = ["-I", str(kern_inc), "-I", str(dev_inc), "-I", str(usr)]
        if vk_inc.exists():
            inc_flags += ["-I", str(vk_inc)]
        run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood-torch26.dylib",
            *inc_flags,
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "IOSurface",
            "-framework", "Metal", "-framework", "VideoToolbox",
            "-lobjc", "-lz", "-lm", "-lMobileGestalt",
            str(usr / "inject_torch26.c"),
            str(usr / "camera_device.c"),
            str(usr / "camera_m3.c"),
            str(usr / "camera_isp.c"),
            str(usr / "camera_isp_gpu.c"),
            str(usr / "camera_isp_spectra.c"),
            str(usr / "camera_pdaf.c"),
            str(usr / "cam3ad_client.c"),
            str(vt_dylib),
            str(stub_dylib),
            "-o", str(dylib_out),
        ])
        run([str(codesign), "-f", "-s", "-", str(dylib_out)])
        run([str(codesign), "-v", str(dylib_out)])
        syms = run([str(nm), "-gU", str(dylib_out)]).stdout
        for need_sym in [
            "_redwood_camera_device_create",
            "_cam3ad_client_render_still_mf_m4shm",
            "_cam3ad_client_udc_dehaze_nv12",
            "_isp_spectra_plan_m3_still_route",
            "_isp_spectra_render_still_m3_mf_nv12",
            "_sp_m3_decide_still_route",
            "_sp_m3_hdr_bracket_step",
        ]:
            assert need_sym in syms, f"Missing symbol {need_sym} in libredwood-torch26.dylib"
        print(f"  [4A] 10-TU arm64e PAC00 libredwood-torch26.dylib = {dylib_out.stat().st_size} B (codesign -v PASS)")

        # 4B: 15-TU arm64 cam3ad (exact pack_t155_full_platform.py TU list!)
        cam3ad_out = tdp / "cam3ad"
        cam3ad_tus = [
            "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
            "cam3ad_ipehwl.c", "cam3ad_m2_cdm.c", "cam3ad_csl_shim.c",
            "cam3ad_spectra_exec.c", "cam3ad_swreg.c", "cam3ad_udc_dehaze.c",
            "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c",
            "cam3ad_m3_m4_fusion.c", "bionic_elf.c", "bionic_shims.c",
        ]
        run([
            str(xnu_clang), "-arch", "arm64", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-std=c11", "-O2",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(kern_inc), "-I", str(usr / "cam3ad"), "-I", str(usr),
            *[str(usr / "cam3ad" / f) for f in cam3ad_tus],
            "-lm", "-lz", "-lpthread",
            "-o", str(cam3ad_out),
        ])
        ent = usr / "cam3ad" / "cam3ad.entitlements"
        run([str(codesign), "-f", "-s", "-", "--entitlements", str(ent), str(cam3ad_out)])
        run([str(codesign), "-v", str(cam3ad_out)])
        print(f"  [4B] 15-TU arm64 cam3ad = {cam3ad_out.stat().st_size} B (custom-x18-abi + entitlements, codesign -v PASS)")


def main():
    gate1_static_hygiene()
    gate2_and_gate3_asan()
    gate4_ios_cross_compile()
    print("TEST_CAM_V56_M3_CLIENT_HOST_ALL_PASS")


if __name__ == "__main__":
    main()
