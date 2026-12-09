#!/usr/bin/env python3
"""
Wave 35 Stock Live-Capture HDR Parity Host Verification Suite (ASan+LSan+UBSan).

Verifies:
  1. Pure-LF (CR=0) hygiene & static wiring across Wave 35 modified files.
  2. sp_m3_measure_preview_luma_nv12 (full-range 420f & video-range 420v) +
     sp_m3_adaptive_shutter_hdr_detect (exact Stock adaptive_shutter_config.xml tiers).
  3. sp_m3_decide_still_route BUG #1 fix: indoor high-ISO high-contrast scenes
     (e.g. IMG_0353 ISO 839 + ADRC 2.90, or adaptive_shutter dark+bright dual-end)
     route to 4N+2S DeghostHDR instead of being swallowed by lowlight_scene 5+0 MFNR.
  4. cam3ad_m3_convert_eeprom_lsc_to_gain_rgba (17x13 full-FOV & 2x ISZ center-50% crop).
  5. cam3ad_m3_m4_execute_multiframe + get_hdr_calib wiring into createHdrDeghostResource
     (live CCM, 17x13x4 multiplicative LSC gain map, packed preview_brightness+adrc, isp_gain).
"""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CHECK_FILES = [
    ROOT / "userland" / "camera_isp_spectra.h",
    ROOT / "userland" / "camera_isp_spectra.c",
    ROOT / "userland" / "camera_device_stream.inc",
    ROOT / "userland" / "cam3ad" / "cam3ad_m3_m4_fusion.h",
    ROOT / "userland" / "cam3ad" / "cam3ad_m3_m4_fusion.c",
    ROOT / "userland" / "cam3ad" / "cam3ad_main.c",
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


def gate1_hygiene():
    print("=== Gate 1: Wave 35 Static Hygiene & Wiring ===")
    for p in CHECK_FILES:
        assert p.exists(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p}"
    stream_inc = (ROOT / "userland" / "camera_device_stream.inc").read_text(encoding="utf-8")
    for tok in [
        "sp_m3_measure_preview_luma_nv12",
        "isp_spectra_plan_m3_still_route_v2",
        "isp_spectra_render_still_m3_mf_nv12_v2",
        "burst_preview_brightness",
    ]:
        assert tok in stream_inc, f"Missing {tok} in camera_device_stream.inc"
    c_main = (ROOT / "userland" / "cam3ad" / "cam3ad_main.c").read_text(encoding="utf-8")
    assert "m3_m4_cb_get_hdr_calib" in c_main and "ops.get_hdr_calib = m3_m4_cb_get_hdr_calib;" in c_main
    print(f"Gate 1 PASS: {len(CHECK_FILES)} files CR=0 & Wave 35 wiring intact")


GATE2_SPECTRA_C = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp_spectra.h"

static sp_m3_route_input_t make_in(void) {
    sp_m3_route_input_t in;
    memset(&in, 0, sizeof(in));
    in.sensor_id = 1u;
    in.width = 4096u;
    in.height = 3072u;
    in.stride = 5120u;
    in.bayer = 0u;
    in.zoom = 1.0f;
    in.eff_iso = 100.0f;
    in.max_m4_1f_iso = 640.0f;
    in.adrc_gain = 1.10f;
    in.hl_clip_pct = 0.0f;
    in.exposure_lines = 400u;
    in.gain = 512u;
    in.gain_unity = 256u;
    in.m4_enabled = true;
    in.m3_mf_enabled = true;
    in.m3_hdr_enabled = true;
    in.m3_uw_enabled = true;
    return in;
}

static void test_preview_luma_and_adaptive_shutter(void) {
    const uint32_t W = 1280u, H = 960u;
    uint8_t *y = (uint8_t *)malloc((size_t)W * H);
    assert(y != NULL);

    /* Full-range 420f: 25% dark (Y=4), 5% bright white text (Y=250), 70% midtone (Y=100) */
    for (uint32_t row = 0u; row < H; row++) {
        uint8_t val = (row < H / 4u) ? 4u : ((row < (H * 3u) / 10u) ? 250u : 100u);
        memset(y + (size_t)row * W, val, W);
    }
    sp_m3_preview_luma_t lum;
    sp_m3_measure_preview_luma_nv12(y, W, W, H, false, &lum);
    assert(lum.valid);
    assert(fabsf(lum.dark_pct - 25.0f) < 1.5f);
    assert(fabsf(lum.bright_pct_245 - 5.0f) < 1.5f);
    assert(lum.mean_y > 75.0f && lum.mean_y < 92.0f);

    /* Stock OV50E40 adaptive_shutter_config.xml tiers: <=200, <=350, <=420 trigger; >420 false */
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 150.0f, &lum) == true);
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 310.0f, &lum) == true);
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 400.0f, &lum) == true);
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 450.0f, &lum) == false);

    /* Video-range 420v: Y=16 -> 0 (dark), Y=235 -> 255 (bright) */
    for (uint32_t row = 0u; row < H; row++) {
        uint8_t val = (row < H / 5u) ? 16u : ((row < H / 4u) ? 235u : 126u);
        memset(y + (size_t)row * W, val, W);
    }
    sp_m3_measure_preview_luma_nv12(y, W, W, H, true, &lum);
    assert(lum.valid);
    assert(fabsf(lum.dark_pct - 20.0f) < 1.5f);
    assert(fabsf(lum.bright_pct_245 - 5.0f) < 1.5f);
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 300.0f, &lum) == true);

    /* UltraWide OV50D40 bright threshold 235/240 (Y=242 triggers UW even when bright_245 == 0) */
    for (uint32_t row = 0u; row < H; row++) {
        uint8_t val = (row < H / 5u) ? 5u : ((row < H / 4u) ? 242u : 90u);
        memset(y + (size_t)row * W, val, W);
    }
    sp_m3_measure_preview_luma_nv12(y, W, W, H, false, &lum);
    assert(lum.valid && lum.bright_pct_245 < 0.01f && lum.bright_pct_240 > 3.0f);
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 320.0f, &lum) == false);
    assert(sp_m3_adaptive_shutter_hdr_detect(3u, 320.0f, &lum) == true);
    assert(sp_m3_adaptive_shutter_hdr_detect(3u, 400.0f, &lum) == false);

    /* Defensive NULL/invalid checks */
    sp_m3_measure_preview_luma_nv12(NULL, 0u, 0u, 0u, false, &lum);
    assert(!lum.valid);
    assert(sp_m3_adaptive_shutter_hdr_detect(1u, 300.0f, &lum) == false);
    free(y);
}

static void test_indoor_hdr_priority(void) {
    sp_m3_route_decision_t dec;

    /* 1. Exact Stock RedMagic IMG_20261209_160629/160632 indoor desk+monitor parity:
     * Sensor ISO=250..400 (<=640), Lux=330, ADRC=2.90, hl_clip=0.0% -> M3 MUST return NONE
     * so 1x Wide routes straight to 13-stage Titan 980 HW 5F-MFSR (SPG4, zero AI blur)! */
    sp_m3_route_input_t in = make_in();
    in.eff_iso = 274.0f;
    in.adrc_gain = 2.90f;
    in.lux_index = 330.0f;
    in.hl_clip_pct = 0.0f;
    in.preview_luma.valid = true;
    in.preview_luma.mean_y = 88.0f;
    in.preview_luma.dark_pct = 18.0f;
    in.preview_luma.bright_pct_245 = 1.2f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 1b. Verify 1x Wide 1F-M4 (<=160) vs Titan 980 HW 5F-MFSR (160..640) handoff */
    sp_m4_route_input_t m4in;
    memset(&m4in, 0, sizeof(m4in));
    m4in.sensor_id = 1u; m4in.width = 4096u; m4in.height = 3072u; m4in.stride = 5120u;
    m4in.zoom = 1.0f; m4in.m4_enabled = true; m4in.mfnr_available = true;
    m4in.max_iso = REDWOOD_M4_1F_TO_HW_MFSR_ISO;
    m4in.eff_iso = 100.0f;
    assert(sp_m4_decide_still_route(&m4in) == SP_M4_ROUTE_M4);
    m4in.eff_iso = 274.0f;
    assert(sp_m4_decide_still_route(&m4in) == SP_M4_ROUTE_MFNR);

    /* 2. True RAW-clipped backlit (hl_clip >= 1.5%) -> DeghostHDR */
    in = make_in();
    in.eff_iso = 250.0f;
    in.hl_clip_pct = 2.1f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 2b. Bright outdoor backlit (lux <= 260 + Stock adaptive_shutter dual-end) -> DeghostHDR */
    in = make_in();
    in.eff_iso = 100.0f;
    in.adrc_gain = 1.20f;
    in.lux_index = 220.0f;
    in.preview_luma.valid = true;
    in.preview_luma.mean_y = 95.0f;
    in.preview_luma.dark_pct = 12.0f;
    in.preview_luma.bright_pct_245 = 1.5f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 2c. True high-ISO (>640) backlit (ADRC=2.90 + adaptive_shutter dual-end) -> DeghostHDR */
    in = make_in();
    in.eff_iso = 839.0f;
    in.adrc_gain = 2.90f;
    in.lux_index = 360.0f;
    in.preview_luma.valid = true;
    in.preview_luma.mean_y = 75.0f;
    in.preview_luma.dark_pct = 20.0f;
    in.preview_luma.bright_pct_245 = 0.8f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 3. Pure flat low-light indoor (Sensor ISO > 640, no clip, no bright preview) -> stays 5F AI MFNR */
    in = make_in();
    in.eff_iso = 1200.0f;
    in.adrc_gain = 1.15f;
    in.lux_index = 380.0f;
    in.preview_luma.valid = true;
    in.preview_luma.mean_y = 60.0f;
    in.preview_luma.dark_pct = 25.0f;
    in.preview_luma.bright_pct_245 = 0.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u && dec.target_short == 0u);

    /* 4. UltraWide OV50D40 backlit high-contrast (eff_iso=600 > 400, ADRC=1.60 + dual-end) -> DeghostHDR */
    in = make_in();
    in.sensor_id = 3u;
    in.eff_iso = 600.0f;
    in.adrc_gain = 1.60f;
    in.lux_index = 320.0f;
    in.preview_luma.valid = true;
    in.preview_luma.dark_pct = 12.0f;
    in.preview_luma.bright_pct_240 = 1.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 5. HDR disabled: high-ISO backlit falls back cleanly to 5F MFNR */
    in = make_in();
    in.eff_iso = 839.0f;
    in.adrc_gain = 2.90f;
    in.hl_clip_pct = 3.0f;
    in.m3_hdr_enabled = false;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u && dec.target_short == 0u);
}

int main(void) {
    test_preview_luma_and_adaptive_shutter();
    test_indoor_hdr_priority();
    printf("W35_GATE2_SPECTRA_PASS\n");
    return 0;
}
'''

GATE3_FUSION_C = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"

static bool g_got_deghost_call = false;
static float g_seen_ccm[9];
static float g_seen_lsc_tl = 0.0f;
static float g_seen_lsc_ctr = 0.0f;
static int32_t g_seen_lsc_w = 0, g_seen_lsc_h = 0;
static float g_seen_packed_adrc = 0.0f;
static float g_seen_isp_gain = 0.0f;
static char  g_seen_mode_name[32];

static nx_mfnr_denoising_resource_t *mock_create_dn_mode(
    int32_t mode_id, int32_t camera_id, const char *mode_name,
    int32_t w, int32_t h, int32_t nums, int32_t *iso,
    float bl, float wl, int32_t cfa, float nidg, float dg)
{
    (void)mode_id; (void)camera_id; (void)w; (void)h; (void)nums; (void)iso;
    (void)bl; (void)wl; (void)cfa; (void)nidg; (void)dg;
    snprintf(g_seen_mode_name, sizeof(g_seen_mode_name), "%s", mode_name ? mode_name : "");
    return (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(nx_mfnr_denoising_resource_t));
}

static nx_mfnr_denoising_resource_t *mock_create_dn(
    int32_t mode_id, int32_t camera_id, int32_t w, int32_t h, int32_t nums, int32_t *iso,
    float bl, float wl, int32_t cfa, float nidg, float dg)
{
    (void)mode_id; (void)camera_id; (void)w; (void)h; (void)nums; (void)iso;
    (void)bl; (void)wl; (void)cfa; (void)nidg; (void)dg;
    return (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(nx_mfnr_denoising_resource_t));
}

static void mock_release_dn(nx_mfnr_denoising_resource_t *r) { free(r); }

static nx_mfnr_hdr_resource_t *mock_create_dghdr(
    uint16_t *low1, uint16_t *low2, float bl, float wl, uint8_t night, int32_t iso_low,
    float wr, float wgr, float wgb, float wb, float hdr_gain,
    int32_t rl, int32_t rt, int32_t rr, int32_t rb,
    float *lsc_map, int32_t lsc_w, int32_t lsc_h,
    float isp_gain, float packed_adrc, float *ccm)
{
    (void)low1; (void)low2; (void)bl; (void)wl; (void)night; (void)iso_low;
    (void)wr; (void)wgr; (void)wgb; (void)wb; (void)hdr_gain;
    (void)rl; (void)rt; (void)rr; (void)rb;
    g_got_deghost_call = true;
    g_seen_lsc_w = lsc_w;
    g_seen_lsc_h = lsc_h;
    g_seen_packed_adrc = packed_adrc;
    g_seen_isp_gain = isp_gain;
    if (ccm != NULL) memcpy(g_seen_ccm, ccm, sizeof(g_seen_ccm));
    if (lsc_map != NULL && lsc_w >= 3 && lsc_h >= 3) {
        g_seen_lsc_tl = lsc_map[0];
        g_seen_lsc_ctr = lsc_map[((lsc_h / 2) * lsc_w + (lsc_w / 2)) * 4];
    }
    return (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(nx_mfnr_hdr_resource_t));
}

static void mock_release_hdr(nx_mfnr_hdr_resource_t *h) { free(h); }

static int g_hdr10_calls = 0;
static int g_dghdr10_calls = 0;

static nx_mfnr_hdr_resource_t *mock_create_hdr_1s(
    uint16_t *low1, float bl, float wl, int32_t iso_low,
    float wr, float wgr, float wgb, float wb, float hdr_gain,
    int32_t rl, int32_t rt, int32_t rr, int32_t rb,
    float *lsc_map, int32_t lsc_w, int32_t lsc_h,
    float isp_gain, float *ccm)
{
    (void)low1; (void)bl; (void)wl; (void)iso_low;
    (void)wr; (void)wgr; (void)wgb; (void)wb; (void)hdr_gain;
    (void)rl; (void)rt; (void)rr; (void)rb;
    (void)lsc_map; (void)lsc_w; (void)lsc_h; (void)isp_gain; (void)ccm;
    return (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(nx_mfnr_hdr_resource_t));
}

static void mock_run_hdr_10(uint16_t **in_frames, nx_mfnr_denoising_resource_t *res,
    nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw)
{
    (void)res; (void)hdr;
    g_hdr10_calls++;
    memcpy(out_raw, in_frames[0], 128u * 96u * sizeof(uint16_t));
}

static void mock_run_dghdr_10(uint16_t **in_frames, nx_mfnr_denoising_resource_t *res,
    nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw)
{
    (void)res; (void)hdr;
    g_dghdr10_calls++;
    memcpy(out_raw, in_frames[0], 128u * 96u * sizeof(uint16_t));
}

static void mock_run_s1(uint16_t *in_raw, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw)
{
    (void)res;
    memcpy(out_raw, in_raw, 128u * 96u * sizeof(uint16_t));
}

static void mock_run_s2(uint16_t **in_frames, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw)
{
    (void)res;
    memcpy(out_raw, in_frames[0], 128u * 96u * sizeof(uint16_t));
}

static void make_ov50e40_shading(float r[221], float gr[221], float gb[221], float b[221]) {
    for (int y = 0; y < 13; y++) {
        float dy = ((float)y - 6.0f) / 6.0f;
        for (int x = 0; x < 17; x++) {
            float dx = ((float)x - 8.0f) / 8.0f;
            float r2 = dx * dx + dy * dy;
            float v = 1023.0f / (1.0f + 2.0f * r2); /* center=1023, corner=204.6 -> gain=5.0 */
            int idx = y * 17 + x;
            r[idx] = v;
            gr[idx] = v * 0.99f;
            gb[idx] = v * 0.99f;
            b[idx] = v * 0.95f;
        }
    }
}

static bool mock_get_hdr_calib(void *u, const cam3ad_m3_mf_req_t *orig_req,
    float out_ccm[9], bool *out_has_ccm,
    float *out_lsc_rgba, uint32_t lsc_cap_floats,
    int32_t *out_lsc_w, int32_t *out_lsc_h)
{
    (void)u; (void)orig_req;
    static const float k_live_ccm[9] = {
        1.55f, -0.45f, -0.10f,
       -0.20f,  1.40f, -0.20f,
        0.05f, -0.55f,  1.50f
    };
    memcpy(out_ccm, k_live_ccm, sizeof(k_live_ccm));
    *out_has_ccm = true;
    float r[221], gr[221], gb[221], b[221];
    make_ov50e40_shading(r, gr, gb, b);
    return cam3ad_m3_convert_eeprom_lsc_to_gain_rgba(r, gr, gb, b, false,
        out_lsc_rgba, lsc_cap_floats, out_lsc_w, out_lsc_h);
}

static void test_lsc_converter(void) {
    float r[221], gr[221], gb[221], b[221];
    make_ov50e40_shading(r, gr, gb, b);
    float full_rgba[CAM3AD_M3_HDR_LSC_FLOATS];
    float isz_rgba[CAM3AD_M3_HDR_LSC_FLOATS];
    int32_t w = 0, h = 0;

    assert(cam3ad_m3_convert_eeprom_lsc_to_gain_rgba(r, gr, gb, b, false,
        full_rgba, CAM3AD_M3_HDR_LSC_FLOATS, &w, &h));
    assert(w == 17 && h == 13);
    const size_t ctr = (6u * 17u + 8u) * 4u;
    assert(fabsf(full_rgba[ctr + 0] - 1.0f) < 1e-4f);
    assert(fabsf(full_rgba[ctr + 1] - 1.0f) < 1e-4f);
    assert(fabsf(full_rgba[0] - 5.0f) < 0.05f); /* corner gain == 1 + 2*(1+1) == 5.0 */

    assert(cam3ad_m3_convert_eeprom_lsc_to_gain_rgba(r, gr, gb, b, true,
        isz_rgba, CAM3AD_M3_HDR_LSC_FLOATS, &w, &h));
    assert(w == 17 && h == 13);
    assert(fabsf(isz_rgba[ctr + 0] - 1.0f) < 1e-4f);
    /* Center-50% crop has r^2 = 0.25 + 0.25 = 0.50 -> gain == 2.0 (strictly < 5.0 full corner) */
    assert(isz_rgba[0] > 1.8f && isz_rgba[0] < 2.2f);
}

static void test_deghost_hdr_calib_wiring(void) {
    const uint32_t W = 128u, H = 96u, STRIDE = 160u;
    const uint32_t fbytes = STRIDE * H;
    const uint32_t n_norm = 2u, n_short = 2u, tot = 4u;
    uint16_t *u_norm = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint16_t *u_short = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint8_t *shm = (uint8_t *)calloc(tot, fbytes);
    uint8_t *out_raw = (uint8_t *)calloc(1u, fbytes);
    assert(u_norm && u_short && shm && out_raw);

    for (uint32_t i = 0u; i < W * H; i++) {
        u_norm[i] = 464u;  /* 400 DN above BL=64 */
        u_short[i] = 164u; /* 100 DN above BL=64 -> exact 4.0x measured ratio */
    }
    for (uint32_t i = 0u; i < n_norm; i++) {
        assert(cam3ad_m3_pack_mipi_raw10(u_norm, W, H, STRIDE, shm + i * fbytes) == 0);
    }
    for (uint32_t i = 0u; i < n_short; i++) {
        assert(cam3ad_m3_pack_mipi_raw10(u_short, W, H, STRIDE, shm + (n_norm + i) * fbytes) == 0);
    }

    cam3ad_mfnr_ops_t mops;
    memset(&mops, 0, sizeof(mops));
    mops.create_dn_res = mock_create_dn;
    mops.create_dn_mode_res = mock_create_dn_mode;
    mops.release_dn_res = mock_release_dn;
    mops.network_denoise_in_raw = mock_run_s1;
    mops.mfnr_network_denoise_in_raw = mock_run_s2;
    mops.create_hdr_deghost_res = mock_create_dghdr;
    mops.release_hdr_res = mock_release_hdr;
    mops.mfnr_network_denoise_deghost_hdr_10 = mock_run_dghdr_10;

    cam3ad_mfnr_ctx_t mctx;
    assert(cam3ad_mfnr_init_with_ops(&mctx, &mops, NULL, NX_MFNR_MODE_NORMAL) == 0);
    mctx.hdr_ready = true;
    mctx.model_loaded = true;

    cam3ad_m3_mf_req_t req;
    memset(&req, 0, sizeof(req));
    req.frame_id = 77u;
    req.camera_id = 0u;
    req.route = (uint32_t)CAM3AD_M3_ROUTE_STAGE3_DGHDR;
    req.width = W; req.height = H; req.stride = STRIDE;
    req.black_level = 64u; req.white_level = 1023u;
    req.num_normal = n_norm; req.num_short = n_short;
    req.total_shm_bytes = tot * fbytes;
    req.flags = CAM3AD_M3_MF_F_SKIP_M4_ISP;
    req.wb_r = 2.0f; req.wb_g = 1.0f; req.wb_b = 1.8f;
    req.adrc_gain = 2.90f;
    req.hdr_gain = 4.0f;
    req.preview_brightness = 88.4f;
    for (uint32_t i = 0u; i < tot; i++) {
        req.slots[i].shm_offset = i * fbytes;
        req.slots[i].byte_length = fbytes;
        req.slots[i].exp_time_ns = (i < n_norm) ? 33333333ULL : 8333333ULL;
        req.slots[i].sensor_gain = 3.5f;
        req.slots[i].digital_gain = (i < n_norm) ? 1.25f : 1.0f;
        req.slots[i].iso = (i < n_norm) ? 438 : 100;
        req.slots[i].is_short = (i >= n_norm) ? 1u : 0u;
    }

    cam3ad_m3_m4_fusion_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.stock_mfnr_ctx = &mctx;
    ops.get_hdr_calib = mock_get_hdr_calib;

    cam3ad_m3_mf_resp_t resp;
    assert(cam3ad_m3_m4_execute_multiframe(&ops, &req, shm, tot * fbytes, out_raw, fbytes, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
    assert(g_got_deghost_call);
    assert(fabsf(g_seen_ccm[0] - 1.55f) < 1e-4f && fabsf(g_seen_ccm[4] - 1.40f) < 1e-4f);
    assert(g_seen_lsc_w == 17 && g_seen_lsc_h == 13);
    assert(fabsf(g_seen_lsc_tl - 5.0f) < 0.05f && fabsf(g_seen_lsc_ctr - 1.0f) < 1e-4f);
    /* Wave 40 de-biased HDR calibration: adrc=2.90 -> soft-knee 1.75, pb=88.4/sqrt(2.90)=51.91 -> floor=51 => packed = 511.75 */
    assert(fabsf(g_seen_packed_adrc - 511.75f) < 1e-2f);
    assert(fabsf(g_seen_isp_gain - 1.25f) < 1e-4f);
    /* Wave 39 Stock ABI parity: Stage 3 HDR must use createDenoisingResource (mode_name=NULL),
     * matching libainativeprocessclient.so::ProcessHdr (mfnr_network_denoising_hdr_in_raw sets "hdr" internally). */
    assert(g_seen_mode_name[0] == '\0');

    cam3ad_mfnr_destroy(&mctx);
    free(u_norm); free(u_short); free(shm); free(out_raw);
}

static void test_live_safe_cap_dghdr_preserves_2short(void) {
    /* Wave 39 silicon-verified svmAlloc peak of libmfnr_network.so (Wave 37 11-alloc peak = 138,163 KB):
     * STAGE3_HDR = 140 MiB (N>=2) / 136 MiB (N=1), STAGE3_DGHDR = 144 MiB (N>=2) / 138 MiB (N=1).
     * 1) Live Shot 2 telemetry (cur_rss=105,904 KB = 104 MiB): 2N+1S fits cleanly (104+96+140=340 <= 350, ocl_cap=150 >= 140)! */
    cam3ad_m3_jetsam_plan_t pl;
    assert(cam3ad_m3_plan_jetsam_budget_v3(
        4096u, 3072u, 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR,
        105904u, false, 384u, 512u, 82u,
        CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP,
        0u, &pl) == 0);
    assert(pl.route == CAM3AD_M3_ROUTE_STAGE3_HDR);
    assert(pl.eff_normal_frames == 2u && pl.eff_short_frames == 1u);
    assert(pl.predicted_peak_mb <= 350u && pl.within_soft_limit);
    assert(pl.ocl_mem_limit_bytes >= 140ULL * 1024ULL * 1024ULL);

    /* 2) Live W38 Shot 2 post-M4 RSS (140,464 KB = 138 MiB): 2N+1S needs 138+96+140=374 > 350,
     *    trims cleanly to 1N+1S (138+72+136=346 <= 350, ocl_cap=140 >= 136 MiB) -> NEVER starves
     *    tone_map_raw's 11th 6,144 KB svmAlloc AND keeps peak RSS < 368 MiB! */
    assert(cam3ad_m3_plan_jetsam_budget_v3(
        4096u, 3072u, 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR,
        140464u, false, 384u, 512u, 82u,
        CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP,
        0u, &pl) == 0);
    assert(pl.route == CAM3AD_M3_ROUTE_STAGE3_HDR);
    assert(pl.eff_normal_frames == 1u && pl.eff_short_frames == 1u);
    assert(pl.predicted_peak_mb <= 350u && pl.within_soft_limit);
    assert(pl.ocl_mem_limit_bytes >= 136ULL * 1024ULL * 1024ULL);

    /* 3) Lean cold RSS (84 MiB): 2N+2S (84 + 120 + 144 = 348 <= 350, ocl_cap=146 >= 144 MiB) preserves 2-short DeghostHDR! */
    assert(cam3ad_m3_plan_jetsam_budget_v3(
        4096u, 3072u, 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR,
        84u * 1024u, false, 384u, 512u, 82u,
        CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP,
        0u, &pl) == 0);
    assert(pl.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR);
    assert(pl.eff_normal_frames == 2u && pl.eff_short_frames == 2u);
    assert(pl.predicted_peak_mb <= 350u && pl.within_soft_limit);
    assert(pl.ocl_mem_limit_bytes >= 144ULL * 1024ULL * 1024ULL);
}

static void test_stage3_1n_never_calls_float_only_abi(void) {
    /* Wave 37 SIGSEGV @ +0x271974 regression:
     * Verify N=1+1 and N=1+2 Stage 3 HDR ALWAYS invoke mfnr_network_denoise_{hdr,deghost_hdr}_10
     * with num_frames=1 and NEVER invoke float-only network_denoise_in_hdr_raw on uint16_t*! */
    g_hdr10_calls = 0;
    g_dghdr10_calls = 0;
    cam3ad_mfnr_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.create_dn_res = mock_create_dn;
    ops.create_dn_mode_res = mock_create_dn_mode;
    ops.release_dn_res = mock_release_dn;
    ops.network_denoise_in_raw = mock_run_s1;
    ops.mfnr_network_denoise_in_raw = mock_run_s2;
    ops.create_hdr_res = mock_create_hdr_1s;
    ops.create_hdr_deghost_res = mock_create_dghdr;
    ops.release_hdr_res = mock_release_hdr;
    ops.mfnr_network_denoise_hdr_in_raw_10 = mock_run_hdr_10;
    ops.mfnr_network_denoise_deghost_hdr_10 = mock_run_dghdr_10;
    ops.network_denoise_in_hdr_raw = NULL; /* MUST NOT be called! */

    cam3ad_mfnr_ctx_t mctx;
    assert(cam3ad_mfnr_init_with_ops(&mctx, &ops, NULL, NX_MFNR_MODE_NORMAL) == 0);
    const uint32_t W = 128u, H = 96u;
    uint16_t *u_n0 = (uint16_t *)calloc(W * H, sizeof(uint16_t));
    uint16_t *u_s0 = (uint16_t *)calloc(W * H, sizeof(uint16_t));
    uint16_t *u_s1 = (uint16_t *)calloc(W * H, sizeof(uint16_t));
    uint16_t *u_out = (uint16_t *)calloc(W * H, sizeof(uint16_t));
    assert(u_n0 && u_s0 && u_s1 && u_out);
    cam3ad_mfnr_frame_desc_t fd;
    memset(&fd, 0, sizeof(fd));
    fd.camera_id = 0; fd.mode_id = NX_MFNR_MODE_NORMAL; fd.width = (int32_t)W; fd.height = (int32_t)H;
    fd.num_frames = 1; fd.iso[0] = 400; fd.black_level = 64.0f; fd.white_level = 1023.0f;
    fd.network_input_depth_gain = 1.0f; fd.depth_gain = 1.0f;
    cam3ad_mfnr_hdr_desc_t hd;
    memset(&hd, 0, sizeof(hd));
    hd.low_raw = u_s0; hd.low_black_level = 64.0f; hd.low_white_level = 1023.0f;
    hd.iso_low = 100; hd.use_10bit_output = true; hd.wb_r = 2.0f; hd.wb_gr = 1.0f; hd.wb_gb = 1.0f; hd.wb_b = 1.6f;
    hd.hdr_gain = 4.0f; hd.adrc_gain = 3.0f;
    uint16_t *one[1] = { u_n0 };
    assert(cam3ad_mfnr_run_stage3_raw_hdr(&mctx, &fd, &hd, one, u_out) == 0);
    assert(cam3ad_mfnr_run_stage3_single_hdr(&mctx, &fd, &hd, u_n0, u_out) == 0);
    assert(g_hdr10_calls == 2);
    hd.low_raw2 = u_s1;
    assert(cam3ad_mfnr_run_stage3_deghost_hdr(&mctx, &fd, &hd, one, u_out) == 0);
    assert(g_dghdr10_calls == 1);
    cam3ad_mfnr_destroy(&mctx);
    free(u_n0); free(u_s0); free(u_s1); free(u_out);
}

int main(void) {
    test_lsc_converter();
    test_deghost_hdr_calib_wiring();
    test_live_safe_cap_dghdr_preserves_2short();
    test_stage3_1n_never_calls_float_only_abi();
    printf("W35_GATE3_FUSION_PASS\n");
    return 0;
}
'''


def main():
    gate1_hygiene()
    with tempfile.TemporaryDirectory(prefix="cam_w35_host_") as td:
        tdir = Path(td)
        g2_src = tdir / "gate2_spectra.c"
        g2_bin = tdir / "gate2_spectra"
        g2_src.write_text(GATE2_SPECTRA_C, encoding="utf-8", newline="\n")
        run([
            "clang", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined",
            "-DCAMERA_ISP_SPECTRA_HOST_TEST",
            f"-I{ROOT / 'userland'}",
            str(g2_src),
            str(ROOT / "userland" / "camera_isp_spectra.c"),
            "-lm", "-lpthread",
            "-o", str(g2_bin),
        ])
        out2 = run([str(g2_bin)]).stdout
        assert "W35_GATE2_SPECTRA_PASS" in out2
        print("Gate 2 PASS:", out2.strip())

        g3_src = tdir / "gate3_fusion.c"
        g3_bin = tdir / "gate3_fusion"
        g3_src.write_text(GATE3_FUSION_C, encoding="utf-8", newline="\n")
        run([
            "clang", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined",
            f"-I{ROOT / 'userland' / 'cam3ad'}",
            str(g3_src),
            str(ROOT / "userland" / "cam3ad" / "cam3ad_m3_m4_fusion.c"),
            str(ROOT / "userland" / "cam3ad" / "cam3ad_mfnr_network.c"),
            str(ROOT / "userland" / "cam3ad" / "cam3ad_stock_opencl_shim.c"),
            str(ROOT / "userland" / "cam3ad" / "bionic_elf.c"),
            str(ROOT / "userland" / "cam3ad" / "bionic_shims.c"),
            "-lz", "-lm", "-lpthread", "-ldl",
            "-o", str(g3_bin),
        ])
        out3 = run([str(g3_bin)]).stdout
        assert "W35_GATE3_FUSION_PASS" in out3
        print("Gate 3 PASS:", out3.strip())

    print("ALL WAVE 35 HOST GATES PASS!")


if __name__ == "__main__":
    main()
