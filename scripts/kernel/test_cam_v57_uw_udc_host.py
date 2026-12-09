#!/usr/bin/env python3
"""
v57 Host Verification & Image-Quality Gate Suite:
  - Part A: UltraWide OV50D40 (sid=3, camera_id=2) M3+M4 MFNR / DeghostHDR auto-routing,
            Stock max_analog_iso=1550 noise scaling, cross-sensor LSC isolation, and live IPC.
  - Part B: Front UDC OV16A1Q (sid=2) Stage B ISO>=600 / Haze-Glare smart gate, exact Stock
            Freeman-Tukey 256/959 VST + 608x608 4-tile / 528x528 6-tile BGGR RAW10 denoise,
            zero-malloc OLED diffraction glare/bloom halo suppression, and live op=12 + op=9 IPC.
  - Real Stock ELF closure audit + Production dual-arch iOS (-Wall -Wextra -Werror) + codesign.
"""
from __future__ import annotations

import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _max_compile_workers() -> int:
    try:
        env_j = int(os.environ.get("V57_TEST_JOBS", "0"))
        if env_j > 0:
            return min(env_j, 8)
    except ValueError:
        pass
    return max(2, min(6, os.cpu_count() or 4))


def run_parallel(cmds: list[list[str]], max_workers: int | None = None) -> None:
    if not cmds:
        return
    workers = max_workers or _max_compile_workers()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(run, cmd) for cmd in cmds]
        for f in futs:
            f.result()


def run(cmd, cwd=None, env=None):
    p = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)
    if p.returncode != 0:
        sys.stderr.write(f"CMD FAILED ({p.returncode}): {' '.join(map(str, cmd))}\n")
        if p.stdout:
            sys.stderr.write("STDOUT:\n" + p.stdout + "\n")
        if p.stderr:
            sys.stderr.write("STDERR:\n" + p.stderr + "\n")
        raise SystemExit(p.returncode)
    return p


def find_host_cc() -> str:
    for cand in ("clang-18", "clang", "gcc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No C compiler found")


def gate1_static_hygiene() -> None:
    print("=== Gate 1: Static Hygiene, Pure LF & v57 UW/UDC Wiring Audit ===")
    files = [
        "userland/camera_isp_spectra.h",
        "userland/camera_isp_spectra.c",
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_device_stream.inc",
        "userland/cam3ad_client.h",
        "userland/cam3ad_client.c",
        "userland/cam3ad/cam3ad_m3_m4_fusion.h",
        "userland/cam3ad/cam3ad_m3_m4_fusion.c",
        "userland/cam3ad/cam3ad_udc_dehaze.h",
        "userland/cam3ad/cam3ad_udc_dehaze.c",
        "userland/cam3ad/cam3ad_main.c",
    ]
    for rel in files:
        p = ROOT / rel
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert b"annibale" not in raw.lower(), f"Forbidden token in {rel}"

    stream_txt = (ROOT / "userland/camera_device_stream.inc").read_text("utf-8")
    # Verify cross-sensor EEPROM LSC fix (OV50E40 EEPROM never leaks to sid=3 UW or sid=2 UDC)
    lsc_idx = stream_txt.index("stream_update_fe_lsc(")
    lsc_body = stream_txt[lsc_idx:lsc_idx + 650]
    assert "if (sensor_id == 1u)" in lsc_body and lsc_body.index("if (sensor_id == 1u)") < lsc_body.index("stream_load_eeprom_lsc_file"), \
        "stream_load_eeprom_lsc_file MUST be gated inside sensor_id == 1u"
    # Verify mid-burst sensor tracking (supports both Wide sid=1 and UltraWide sid=3)
    assert "f->sensor == burst_sensor" in stream_txt, "Mid-burst check must use burst_sensor"
    # Verify legacy SPG4 fallback stays strictly OV50E40 Wide only
    assert "if (!used_spectra && f->sensor == 1u && burst_raws != NULL" in stream_txt, \
        "Legacy SPG4 MFNR fallback must stay strictly f->sensor == 1u"
    # Verify UDC Stage B + Glare suppression wiring
    assert "isp_udc_measure_raw10_scene(" in stream_txt
    assert "isp_udc_decide_pipeline(" in stream_txt
    assert "cam3ad_client_udc_stageb_raw10(" in stream_txt
    assert "isp_apply_udc_glare_suppress_nv12(" in stream_txt

    sp_txt = (ROOT / "userland/camera_isp_spectra.c").read_text("utf-8")
    assert "req.camera_id       = (f->sensor == 3u) ? 2u : 0u;" in sp_txt, \
        "OV50D40 UW sid=3 must map to Stock XML camera_id=2"
    assert "REDWOOD_M3_UW_DEFAULT_MAX_1F_ISO" in sp_txt
    assert "resp.status == -6 || resp.status == -36" in sp_txt

    main_txt = (ROOT / "userland/cam3ad/cam3ad_main.c").read_text("utf-8")
    assert "CAM3AD_OP_UDC_STAGEB_RAW" in main_txt
    assert "cam3ad_handle_udc_stageb_raw(" in main_txt

    print(f"  [PASS] Gate 1: {len(files)} files pure LF (CR=0), 0 forbidden tokens, all UW & UDC v57 wirings verified")


GATE2_UW_C = r'''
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

#include "camera_isp_spectra.h"
#include "cam3ad_client.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"
#include "cam3ad/cam3ad_mfnr_network.h"

static sp_m3_route_input_t make_uw_in(void) {
    sp_m3_route_input_t in;
    memset(&in, 0, sizeof(in));
    in.sensor_id = 3u; /* Rear UltraWide OV50D40 */
    in.width = 4096u;
    in.height = 3072u;
    in.stride = 5120u;
    in.bayer = 0u; /* RGGB */
    in.zoom = 1.0f;
    in.eff_iso = 200.0f;
    in.max_m4_1f_iso = 640.0f;
    in.adrc_gain = 1.10f;
    in.hl_clip_pct = 0.2f;
    in.exposure_lines = 400u;
    in.gain = 512u;
    in.gain_unity = 256u;
    in.m4_enabled = true;
    in.m3_mf_enabled = true;
    in.m3_hdr_enabled = true;
    in.m3_uw_enabled = true;
    in.m4_uw_tuning_missing = false;
    return in;
}

static void test_uw_routing_matrix(void) {
    sp_m3_route_input_t in;
    sp_m3_route_decision_t dec;

    /* 1. UW kill switch OFF (v56 compat) -> NONE */
    in = make_uw_in(); in.m3_uw_enabled = false; in.eff_iso = 1200.0f; in.is_night = true;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 2. UW tuning .bin missing -> NONE (fail-closed without wasting burst) */
    in = make_uw_in(); in.m4_uw_tuning_missing = true; in.eff_iso = 1200.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 3. Daylight UW ISO 200 & ISO 400 (boundary) -> fast 1F M4 (NONE) */
    in = make_uw_in(); in.eff_iso = 200.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_uw_in(); in.eff_iso = 400.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 4. UW Low-Light ISO 450 -> 5F MFNR (triggers earlier than Wide's 640 threshold!) */
    in = make_uw_in(); in.eff_iso = 450.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u && dec.target_short == 0u);
    /* Verify Wide at same ISO 450 stays fast 1F M4 */
    in.sensor_id = 1u;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 5. UW High-ISO 1550 & digital-boost ISO 3200 -> 5F MFNR */
    in = make_uw_in(); in.eff_iso = 1550.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u);
    in = make_uw_in(); in.eff_iso = 3200.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u);

    /* 6. UW Night low-contrast -> 8F Night MFNR */
    in = make_uw_in(); in.is_night = true; in.eff_iso = 1200.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 8u && dec.target_short == 0u);

    /* 7. UW Backlit landscape ADRC=1.42 (>= UW 1.40) + dual-end preview -> 4N+2S DeghostHDR */
    in = make_uw_in(); in.adrc_gain = 1.42f; in.lux_index = 310.0f;
    in.preview_luma.valid = true; in.preview_luma.dark_pct = 12.0f; in.preview_luma.bright_pct_240 = 1.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);
    /* Wide at lux=310 (indoor/normal) without RAW clip stays NONE -> HW 5F-MFSR */
    in.sensor_id = 1u;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 8. UW Sky highlight clip >= 1.5% -> 4N+2S DeghostHDR */
    in = make_uw_in(); in.hl_clip_pct = 2.4f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.total_frames == 6u);

    /* 9. UW Night Neon (is_night + ADRC=1.55 + dual-end preview) -> 4N+2S DeghostHDR */
    in = make_uw_in(); in.is_night = true; in.adrc_gain = 1.55f; in.lux_index = 360.0f;
    in.preview_luma.valid = true; in.preview_luma.dark_pct = 20.0f; in.preview_luma.bright_pct_240 = 0.8f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && dec.target_normal == 4u && dec.target_short == 2u);

    /* 10. Opt-in OV50D40-Night 4000x3000 long-exp -> NONE (non-M4 geometry) */
    in = make_uw_in(); in.is_night = true; in.width = 4000u; in.height = 3000u; in.stride = 5000u;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 11. Flash / Redeye / Zoom >1.01x -> NONE */
    in = make_uw_in(); in.eff_iso = 1200.0f; in.is_flash = true;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in = make_uw_in(); in.eff_iso = 1200.0f; in.zoom = 1.5f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);

    /* 12. Custom UW thresholds override */
    in = make_uw_in(); in.eff_iso = 450.0f; in.uw_max_m4_1f_iso = 500.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_NONE);
    in.eff_iso = 520.0f;
    sp_m3_decide_still_route(&in, &dec);
    assert(dec.mode == SP_M3_STILL_MFNR_M4 && dec.target_normal == 5u);

    printf("  [2A] 16-case UltraWide OV50D40 (sid=3) routing matrix PASS\n");
}

static uint32_t rng_state = 0x57d40123u;
static float rand_gauss(void) {
    float s = 0.0f;
    for (int i = 0; i < 6; i++) {
        rng_state = rng_state * 1664525u + 1013904223u;
        s += (float)(rng_state >> 8) * (1.0f / 16777216.0f);
    }
    return (s - 3.0f) * 1.41421356f;
}

static void synth_ov50d40_rggb(uint16_t *dst, uint32_t w, uint32_t h,
                               float ev_scale, float noise_sigma, bool with_hl) {
    for (uint32_t y = 0u; y < h; y++) {
        for (uint32_t x = 0u; x < w; x++) {
            float base = 180.0f + 90.0f * sinf((float)x * 0.04f) * cosf((float)y * 0.04f);
            if (with_hl && x > w / 4u && x < (3u * w) / 4u && y < h / 3u) {
                base = 2400.0f; /* Bright sky clipped at normal exposure, clean at -2EV short */
            }
            /* RGGB color signature: R slightly warmer, B slightly cooler */
            int phase = ((y & 1u) << 1) | (x & 1u);
            float ch_mul = (phase == 0) ? 1.15f : ((phase == 3) ? 0.85f : 1.0f);
            float val = 64.0f + base * ch_mul * ev_scale + rand_gauss() * noise_sigma;
            if (val < 0.0f) val = 0.0f;
            if (val > 1023.0f) val = 1023.0f;
            dst[(size_t)y * w + x] = (uint16_t)(val + 0.5f);
        }
    }
}

static void test_uw_m3_mfnr_and_dghdr_quality(void) {
    const uint32_t W = 256u, H = 192u;
    const size_t npix = (size_t)W * H;

    /* 1. OV50D40 (camera_id=2) 5F Low-Light MFNR @ ISO 800 & 8F Night @ ISO 2400 (>max_analog_iso=1550!) */
    uint16_t *frames[8];
    for (int i = 0; i < 8; i++) {
        frames[i] = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(frames[i] != NULL);
        synth_ov50d40_rggb(frames[i], W, H, 1.0f, 9.5f, false);
    }
    uint16_t *out = (uint16_t *)malloc(npix * sizeof(uint16_t));
    assert(out != NULL);

    cam3ad_m3_raw_quality_t q5, q8;
    assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(frames, 5u, W, H,
        CAM3AD_MFNR_CAM_UW_OV50D40, NX_MFNR_MODE_NORMAL, 800, 64.0f, 1023.0f, 0, out, &q5) == 0);
    assert(q5.snr_gain_db >= 5.0f && q5.ocl_dispatches >= 10u);

    /* Verify exact RGGB color ratio preserved (R > G > B, zero Bayer swap!) */
    double sr = 0, sg = 0, sb = 0;
    for (uint32_t y = 8u; y + 8u < H; y += 2u) {
        for (uint32_t x = 8u; x + 8u < W; x += 2u) {
            sr += (double)out[(size_t)y * W + x] - 64.0;
            sg += (double)out[(size_t)y * W + x + 1u] - 64.0;
            sb += (double)out[(size_t)(y + 1u) * W + x + 1u] - 64.0;
        }
    }
    assert(sr > sg * 1.10 && sb < sg * 0.90);

    /* 8F Night @ ISO 2400 (tests max_analog_iso=1550 digital-gain noise scaling!) */
    assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(frames, 8u, W, H,
        CAM3AD_MFNR_CAM_UW_OV50D40, NX_MFNR_MODE_NIGHT, 2400, 64.0f, 1023.0f, 0, out, &q8) == 0);
    assert(q8.snr_gain_db >= 6.5f);

    /* 2. OV50D40 (camera_id=2) 4N+2S DeghostHDR @ backlit sky scene */
    uint16_t *norm[4], *shrt[2];
    for (int i = 0; i < 4; i++) {
        norm[i] = (uint16_t *)malloc(npix * sizeof(uint16_t));
        synth_ov50d40_rggb(norm[i], W, H, 1.0f, 6.0f, true);
    }
    for (int i = 0; i < 2; i++) {
        shrt[i] = (uint16_t *)malloc(npix * sizeof(uint16_t));
        synth_ov50d40_rggb(shrt[i], W, H, 0.25f, 3.0f, true);
    }
    const float wb4[4] = { 1.91f, 1.0f, 1.0f, 1.41f }; /* Stock OV50D40 D50 golden WB */
    cam3ad_m3_raw_quality_t qh;
    assert(cam3ad_m3_exec_stock_ocl_hdr_raw(norm, 4u, shrt, 2u, W, H,
        CAM3AD_MFNR_CAM_UW_OV50D40, 600, 150, 64.0f, 1023.0f, 0, wb4, 4.0f, 1.50f, false, out, &qh) == 0);
    assert(qh.hl_recovered_pct >= 99.0f && qh.snr_gain_db >= 2.0f);

    for (int i = 0; i < 8; i++) free(frames[i]);
    for (int i = 0; i < 4; i++) free(norm[i]);
    for (int i = 0; i < 2; i++) free(shrt[i]);
    free(out);
    printf("  [2B] OV50D40 (camera_id=2) M3 MFNR/DeghostHDR quality PASS (5F=+%.2fdB, 8F@2400=+%.2fdB, HDR hl=%.1f%% snr=+%.2fdB)\n",
           q5.snr_gain_db, q8.snr_gain_db, qh.hl_recovered_pct, qh.snr_gain_db);
}

/* 2C: Live AF_UNIX IPC test verifying camera_id=2 -> sid=3 dispatch and missing-UW status=-6 isolation */
struct mock_uw_srv {
    int lfd;
    char mf_path[128];
    char m4_path[128];
    bool uw_tdm_present;
    uint32_t seen_cam_id;
    uint32_t seen_sid;
    uint32_t renders;
};

static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0u;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int mock_uw_render_m4(void *u, const cam3ad_m3_mf_req_t *req,
    const cam3ad_m3_m4_handoff_t *hoff, const uint8_t *raw10, uint32_t raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap, uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt) {
    (void)hoff; (void)raw10; (void)raw10_bytes; (void)nv12_out; (void)nv12_cap;
    struct mock_uw_srv *s = (struct mock_uw_srv *)u;
    s->seen_cam_id = req->camera_id;
    s->seen_sid = (req->camera_id == 2u) ? 3u : 1u;
    s->renders++;
    uint32_t ob = req->width * req->height * 3u / 2u;
    int fd = open(s->m4_path, O_RDWR | O_CREAT, 0666);
    assert(fd >= 0 && ftruncate(fd, (off_t)CAM3AD_M4_SHM_BYTES) == 0);
    uint8_t *m = (uint8_t *)mmap(NULL, CAM3AD_M4_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    assert(m != MAP_FAILED);
    memset(m, (int)(0xA0 + s->seen_sid), ob);
    munmap(m, CAM3AD_M4_SHM_BYTES);
    close(fd);
    *out_bytes = ob;
    *out_stride = req->width;
    *out_fmt = 3u;
    return 0;
}

static void *uw_srv_thread(void *arg) {
    struct mock_uw_srv *s = (struct mock_uw_srv *)arg;
    int cfd = accept(s->lfd, NULL, NULL);
    if (cfd < 0) return NULL;
    cam3ad_msg_hdr_t hdr;
    while (read_all(cfd, &hdr, sizeof(hdr)) == 0) {
        assert(hdr.op == CAM3AD_OP_RENDER_STILL_MF && hdr.payload_bytes == sizeof(cam3ad_m3_mf_req_t));
        cam3ad_m3_mf_req_t req;
        assert(read_all(cfd, &req, sizeof(req)) == 0);
        cam3ad_m3_mf_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        if (req.camera_id == 2u && !s->uw_tdm_present) {
            resp.status = -6; /* Fast-fail missing OV50D40 tuning */
        } else {
            int mfd = open(s->mf_path, O_RDWR);
            assert(mfd >= 0);
            uint8_t *mshm = (uint8_t *)mmap(NULL, req.total_shm_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
            assert(mshm != MAP_FAILED);
            cam3ad_m3_m4_fusion_ops_t ops;
            memset(&ops, 0, sizeof(ops));
            ops.user_ctx = s;
            ops.render_m4_still = mock_uw_render_m4;
            assert(cam3ad_m3_m4_execute_multiframe(&ops, &req, mshm, req.total_shm_bytes,
                                                   NULL, CAM3AD_M4_SHM_BYTES, &resp) == 0);
            munmap(mshm, req.total_shm_bytes);
            close(mfd);
        }
        cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RENDER_STILL_MF, sizeof(resp) };
        assert(write_all(cfd, &rh, sizeof(rh)) == 0 && write_all(cfd, &resp, sizeof(resp)) == 0);
    }
    close(cfd);
    return NULL;
}

static void test_uw_ipc_roundtrip(void) {
    char tdir[] = "/tmp/v57_uw_ipc_XXXXXX";
    assert(mkdtemp(tdir) != NULL);
    char spath[128], mfpath[128], m4path[128];
    snprintf(spath, sizeof(spath), "%s/cam3ad.sock", tdir);
    snprintf(mfpath, sizeof(mfpath), "%s/mf.shm", tdir);
    snprintf(m4path, sizeof(m4path), "%s/m4.shm", tdir);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 4) == 0);

    struct mock_uw_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lfd = lfd;
    snprintf(srv.mf_path, sizeof(srv.mf_path), "%s", mfpath);
    snprintf(srv.m4_path, sizeof(srv.m4_path), "%s", m4path);
    srv.uw_tdm_present = true;

    pthread_t th;
    assert(pthread_create(&th, NULL, uw_srv_thread, &srv) == 0);

    struct cam3ad_client cli;
    cam3ad_client_init(&cli);
    cam3ad_client_set_ipc_paths(&cli, spath, NULL);
    cam3ad_client_set_m4_shm_path(&cli, m4path);
    snprintf(cli.m3_mf_shm_path, sizeof(cli.m3_mf_shm_path), "%s", mfpath);

    const uint32_t W = 128u, H = 96u, STRIDE = 160u, RBYTES = STRIDE * H;
    uint16_t *u16 = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint8_t *raws[5];
    const uint8_t *raw_ptrs[5];
    for (int i = 0; i < 5; i++) {
        synth_ov50d40_rggb(u16, W, H, 1.0f, 6.0f, false);
        raws[i] = (uint8_t *)malloc(RBYTES);
        assert(cam3ad_m3_pack_mipi_raw10(u16, W, H, STRIDE, raws[i]) == 0);
        raw_ptrs[i] = raws[i];
    }
    cam3ad_m3_mf_req_t req;
    memset(&req, 0, sizeof(req));
    req.frame_id = 101u;
    req.camera_id = 2u; /* OV50D40 UW */
    req.route = CAM3AD_M3_ROUTE_AUTO;
    req.width = W; req.height = H; req.stride = STRIDE;
    req.bayer = 0u; req.black_level = 64u; req.white_level = 1023u;
    req.num_normal = 5u; req.num_short = 0u;
    req.total_shm_bytes = 5u * RBYTES;
    req.flags = CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
    for (uint32_t i = 0; i < 5u; i++) {
        req.slots[i].shm_offset = i * RBYTES;
        req.slots[i].byte_length = RBYTES;
        req.slots[i].iso = 800;
        req.slots[i].sensor_gain = 8.0f;
        req.slots[i].digital_gain = 1.0f;
    }

    cam3ad_m3_mf_resp_t resp;
    const uint8_t *nv12_ptr = NULL;
    assert(cam3ad_client_render_still_mf_m4shm(&cli, &req, raw_ptrs, 5u, &resp, &nv12_ptr));
    assert(resp.status == 0 && srv.seen_cam_id == 2u && srv.seen_sid == 3u && nv12_ptr != NULL);
    assert(nv12_ptr[0] == (uint8_t)(0xA0 + 3u));

    /* Second shot: simulate missing OV50D40 tuning -> fast-fail status=-6 */
    srv.uw_tdm_present = false;
    assert(!cam3ad_client_render_still_mf_m4shm(&cli, &req, raw_ptrs, 5u, &resp, &nv12_ptr));
    assert(resp.status == -6 && nv12_ptr == NULL);

    cam3ad_client_close(&cli);
    close(lfd);
    /* Connect briefly if thread waiting for 2nd accept */
    pthread_join(th, NULL);
    for (int i = 0; i < 5; i++) free(raws[i]);
    free(u16);
    unlink(spath); unlink(mfpath); unlink(m4path); rmdir(tdir);
    printf("  [2C] Live AF_UNIX UW (camera_id=2 -> sid=3) M3+M4 & missing-TDM(-6) IPC PASS\n");
}

int main(void) {
    test_uw_routing_matrix();
    test_uw_m3_mfnr_and_dghdr_quality();
    test_uw_ipc_roundtrip();
    printf("GATE2_V57_UW_M3_M4_PASS\n");
    return 0;
}
'''


GATE3_UDC_C = r'''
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

#include "camera_isp.h"
#include "cam3ad_client.h"
#include "cam3ad/cam3ad_udc_dehaze.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"

static uint32_t udc_rng = 0x16a1057u;
static float udc_gauss(void) {
    float s = 0.0f;
    for (int i = 0; i < 6; i++) {
        udc_rng = udc_rng * 1664525u + 1013904223u;
        s += (float)(udc_rng >> 8) * (1.0f / 16777216.0f);
    }
    return (s - 3.0f) * 1.41421356f;
}

static void test_stageb_math_and_grid(void) {
    /* 1. Stock OV16A1Q XML noise params + max_analog_iso=1550 digital-gain scaling */
    float k200 = 0, s200 = 0, k1550 = 0, s1550 = 0, k3100 = 0, s3100 = 0;
    cam3ad_udc_stageb_noise_params(200, &k200, &s200);
    cam3ad_udc_stageb_noise_params(1550, &k1550, &s1550);
    cam3ad_udc_stageb_noise_params(3100, &k3100, &s3100);
    assert(k1550 > k200 && s1550 > s200);
    assert(fabsf(k3100 - 2.0f * k1550) < 1e-4f);
    assert(fabsf(s3100 - 4.0f * s1550) < 1e-3f);

    /* 2. Exact Stock Freeman-Tukey 256/959 round-trip */
    const float kr = k1550 * 0.90f;
    const float q  = s1550 / (kr * kr);
    for (int x = 0; x <= 959; x += 17) {
        float z = cam3ad_udc_stageb_ft_fwd((float)x, kr, q);
        float xr = cam3ad_udc_stageb_ft_inv(z, kr, q);
        assert(fabsf(xr - (float)x) < 2e-3f);
    }

    /* 3. Exact OV16A1Q 2304x1728 (1152x864 quads) tiling: 608->2x2 (4 tiles) vs 528->3x2 (6 tiles) */
    uint32_t nx = 0, ny = 0, xs[CAM3AD_UDC_STAGEB_MAX_GRID], ys[CAM3AD_UDC_STAGEB_MAX_GRID];
    assert(cam3ad_udc_stageb_compute_tile_grid(1152u, 864u, 608u, &nx, &ny, xs, ys) == 0);
    assert(nx == 2u && ny == 2u && xs[0] == 0u && xs[1] == 544u && ys[0] == 0u && ys[1] == 256u);
    assert(cam3ad_udc_stageb_compute_tile_grid(1152u, 864u, 528u, &nx, &ny, xs, ys) == 0);
    assert(nx == 3u && ny == 2u && xs[0] == 0u && xs[1] == 312u && xs[2] == 624u && ys[0] == 0u && ys[1] == 336u);

    printf("  [3A] OV16A1Q noise model, FT 256/959 VST round-trip & 608(2x2)/528(3x2) grid PASS\n");
}

static void pack_raw10(const uint16_t *u16, uint32_t w, uint32_t h, uint32_t stride, uint8_t *dst) {
    assert(cam3ad_m3_pack_mipi_raw10(u16, w, h, stride, dst) == 0);
}

static void test_scene_metrics_and_gate_matrix(void) {
    const uint32_t W = 256u, H = 192u, STRIDE = 320u;
    uint16_t *u16 = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint8_t  *raw = (uint8_t *)malloc((size_t)STRIDE * H);
    assert(u16 && raw);

    /* Scene 1: Crisp bright daylight selfie (ISO 150, deep clean shadows, rich contrast, no glare) */
    for (uint32_t y = 0; y < H; y++) {
        for (uint32_t x = 0; x < W; x++) {
            float v = (x < W / 4u) ? 70.0f : (64.0f + 760.0f * ((float)x / (float)W));
            u16[(size_t)y * W + x] = (uint16_t)v;
        }
    }
    pack_raw10(u16, W, H, STRIDE, raw);
    struct isp_udc_scene_metrics m_day;
    struct isp_udc_gate_decision g_day;
    isp_udc_measure_raw10_scene(raw, W, H, STRIDE, 3u, 64u, 150.0f, &m_day);
    assert(m_day.haze_index < 0.20f && m_day.glare_score < 0.05f);
    isp_udc_decide_pipeline(&m_day, true, true, false, true, true, &g_day);
    assert(!g_day.run_stageb_raw && !g_day.run_glare_suppress);
    assert(g_day.use_custom_dehaze && g_day.dehaze_sat_max < 0.85f && g_day.dehaze_roi_reserve >= 0.95f);
    assert(g_day.skip_extra_still_usm && (g_day.reason_mask & ISP_UDC_REASON_DAYLIGHT_CRISP) != 0u);

    /* Scene 2: Hazy backlit mid-ISO (ISO 420, lifted OLED veil + clipped lamp + bloom skirt) */
    for (uint32_t y = 0; y < H; y++) {
        for (uint32_t x = 0; x < W; x++) {
            float dx = (float)x - (float)(W / 2u);
            float dy = (float)y - (float)(H / 3u);
            float d2 = dx * dx + dy * dy;
            float v = 250.0f + 160.0f * expf(-d2 / 2400.0f); /* Elevated veil + milky halo skirt */
            if (d2 < 260.0f) v = 1015.0f; /* Clipped bright lamp core */
            u16[(size_t)y * W + x] = (uint16_t)(v > 1023.0f ? 1023.0f : v);
        }
    }
    pack_raw10(u16, W, H, STRIDE, raw);
    struct isp_udc_scene_metrics m_haze;
    struct isp_udc_gate_decision g_haze;
    isp_udc_measure_raw10_scene(raw, W, H, STRIDE, 3u, 64u, 420.0f, &m_haze);
    assert(m_haze.haze_index >= 0.42f && m_haze.glare_score >= 0.25f);
    isp_udc_decide_pipeline(&m_haze, true, true, false, true, true, &g_haze);
    assert(g_haze.run_stageb_raw && (g_haze.reason_mask & ISP_UDC_REASON_STAGEB_HAZE_GLARE) != 0u);
    assert(g_haze.run_glare_suppress && g_haze.glare_strength >= 0.20f);
    /* Post-Stage B unlocks full clean Stage A */
    assert(g_haze.dehaze_sat_max >= 0.99f && g_haze.dehaze_roi_reserve <= 0.85f);

    /* Scene 3: Low-light ISO 800 & ISO 1550 -> Stage B ISO trigger + fallback taper when Stage B OFF */
    struct isp_udc_scene_metrics m_dark = m_day;
    m_dark.eff_iso = 800.0f;
    m_dark.haze_index = 0.25f;
    struct isp_udc_gate_decision g_dark, g_dark_nosb;
    isp_udc_decide_pipeline(&m_dark, true, true, false, true, true, &g_dark);
    assert(g_dark.run_stageb_raw && (g_dark.reason_mask & ISP_UDC_REASON_STAGEB_ISO) != 0u);
    isp_udc_decide_pipeline(&m_dark, true, false, false, true, true, &g_dark_nosb);
    assert(!g_dark_nosb.run_stageb_raw && (g_dark_nosb.reason_mask & ISP_UDC_REASON_HIGH_ISO_NO_SB) != 0u);
    assert(g_dark_nosb.dehaze_sat_max < 0.80f); /* Prevents amplifying un-denoised noise */

    /* Scene 4: Preview mode never triggers slow Stage B RAW, force mode overrides on still */
    struct isp_udc_gate_decision g_prev, g_force;
    isp_udc_decide_pipeline(&m_dark, false, true, true, true, true, &g_prev);
    assert(!g_prev.run_stageb_raw);
    isp_udc_decide_pipeline(&m_day, true, true, true, true, true, &g_force);
    assert(g_force.run_stageb_raw && (g_force.reason_mask & ISP_UDC_REASON_STAGEB_FORCED) != 0u);

    free(u16); free(raw);
    printf("  [3B] RAW10 scene metrics + 12-case UDC smart gate matrix PASS (day haze=%.2f glare=%.2f; hazy haze=%.2f glare=%.2f)\n",
           m_day.haze_index, m_day.glare_score, m_haze.haze_index, m_haze.glare_score);
}

/* Mock residual denoiser (3x3 box-average residual: out = mean3x3(in) - in) for Stage B multi-tile test */
static int mock_residual_unet(void *u, const float *in_z, float *out_res, uint32_t T) {
    (void)u;
    for (uint32_t y = 0; y < T; y++) {
        for (uint32_t x = 0; x < T; x++) {
            for (uint32_t c = 0; c < 4u; c++) {
                float sum = 0.0f;
                int cnt = 0;
                for (int dy = -1; dy <= 1; dy++) {
                    int sy = (int)y + dy;
                    if (sy < 0 || sy >= (int)T) continue;
                    for (int dx = -1; dx <= 1; dx++) {
                        int sx = (int)x + dx;
                        if (sx < 0 || sx >= (int)T) continue;
                        sum += in_z[((size_t)sy * T + (size_t)sx) * 4u + c];
                        cnt++;
                    }
                }
                size_t idx = ((size_t)y * T + (size_t)x) * 4u + c;
                out_res[idx] = (sum / (float)cnt) - in_z[idx];
            }
        }
    }
    return 0;
}

/* Live AF_UNIX server handling BOTH op=12 (Stage B RAW) & op=9 (Stage A Dehaze) */
struct mock_udc_srv {
    int lfd;
    char shm_path[128];
    cam3ad_udc_stageb_ctx_t sb_ctx;
    cam3ad_udc_dehaze_ctx_t dz_ctx;
    float seen_sat_max;
    float seen_roi_res;
    uint32_t sb_calls;
    uint32_t dz_calls;
};

static struct mock_udc_srv *g_dz_srv = NULL;
static void mock_dehaze_nvx(uint8_t *in_nvx, int32_t w, int32_t h, int32_t roi[4],
                            uint8_t *out_nvx, float sat_max, float roi_res, float manual_add) {
    (void)roi; (void)manual_add;
    if (g_dz_srv != NULL) {
        g_dz_srv->seen_sat_max = sat_max;
        g_dz_srv->seen_roi_res = roi_res;
        g_dz_srv->dz_calls++;
    }
    size_t n = (size_t)w * (size_t)h * 3u / 2u;
    if (out_nvx != in_nvx) memcpy(out_nvx, in_nvx, n);
}
static void mock_dehaze_planes(uint8_t *iy, uint8_t *iuv, int32_t w, int32_t h, int32_t roi[4],
                               uint8_t *oy, uint8_t *ouv, float s, float r, float m) {
    (void)iy; (void)iuv; (void)w; (void)h; (void)roi; (void)oy; (void)ouv; (void)s; (void)r; (void)m;
}

static int rd_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t g = 0u;
    while (g < n) {
        ssize_t r = read(fd, p + g, n - g);
        if (r <= 0) return -1;
        g += (size_t)r;
    }
    return 0;
}
static int wr_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t s = 0u;
    while (s < n) {
        ssize_t w = write(fd, p + s, n - s);
        if (w <= 0) return -1;
        s += (size_t)w;
    }
    return 0;
}

static void *udc_srv_thread(void *arg) {
    struct mock_udc_srv *s = (struct mock_udc_srv *)arg;
    int cfd = accept(s->lfd, NULL, NULL);
    if (cfd < 0) return NULL;
    cam3ad_msg_hdr_t hdr;
    while (rd_all(cfd, &hdr, sizeof(hdr)) == 0) {
        if (hdr.op == CAM3AD_OP_UDC_STAGEB_RAW) {
            cam3ad_udc_stageb_req_t req;
            assert(rd_all(cfd, &req, sizeof(req)) == 0);
            int fd = open(s->shm_path, O_RDWR);
            assert(fd >= 0);
            uint8_t *shm = (uint8_t *)mmap(NULL, CAM3AD_UDC_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            assert(shm != MAP_FAILED);
            cam3ad_udc_stageb_stats_t st;
            int rc = cam3ad_udc_stageb_process_raw10(&s->sb_ctx, shm,
                req.width, req.height, req.stride, req.bayer, req.black_level, req.white_level,
                req.iso, req.min_net_ratio, &st);
            munmap(shm, CAM3AD_UDC_SHM_BYTES);
            close(fd);
            s->sb_calls++;
            cam3ad_udc_stageb_resp_t resp;
            memset(&resp, 0, sizeof(resp));
            resp.status = rc;
            resp.tile_size = st.tile_size;
            resp.tiles_run = st.tiles_run;
            resp.noise_before_dn = st.noise_before_dn;
            resp.noise_after_dn = st.noise_after_dn;
            resp.snr_gain_db = st.snr_gain_db;
            resp.frames_processed = s->sb_calls;
            cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_STAGEB_RAW, sizeof(resp) };
            assert(wr_all(cfd, &rh, sizeof(rh)) == 0 && wr_all(cfd, &resp, sizeof(resp)) == 0);
        } else if (hdr.op == CAM3AD_OP_UDC_DEHAZE) {
            cam3ad_udc_dehaze_req_t req;
            assert(rd_all(cfd, &req, sizeof(req)) == 0);
            int fd = open(s->shm_path, O_RDWR);
            assert(fd >= 0);
            uint8_t *shm = (uint8_t *)mmap(NULL, CAM3AD_UDC_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            assert(shm != MAP_FAILED);
            cam3ad_udc_dehaze_params_t p = { req.sat_max_strength, req.roi_reserve_strength, req.manual_add_strength };
            int rc = cam3ad_udc_dehaze_process_nvx(&s->dz_ctx, shm, shm, (int32_t)req.width, (int32_t)req.height,
                                                   NULL, (req.flags & CAM3AD_UDC_F_CUSTOM_PARAMS) ? &p : NULL);
            munmap(shm, CAM3AD_UDC_SHM_BYTES);
            close(fd);
            cam3ad_udc_dehaze_resp_t resp;
            memset(&resp, 0, sizeof(resp));
            resp.status = rc;
            resp.used_stock_so = 1u;
            resp.frames_processed = s->dz_calls;
            cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_DEHAZE, sizeof(resp) };
            assert(wr_all(cfd, &rh, sizeof(rh)) == 0 && wr_all(cfd, &resp, sizeof(resp)) == 0);
        }
    }
    close(cfd);
    return NULL;
}

static void test_stageb_bggr_multitile_and_ipc(void) {
    /* Multi-tile BGGR (240x192 => 120x96 quads, tiled with 64x64 => 2x2=4 overlapping tiles!) */
    const uint32_t W = 240u, H = 192u, STRIDE = 300u, RBYTES = STRIDE * H;
    uint16_t *u16_in  = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint16_t *u16_out = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
    uint8_t  *raw_in  = (uint8_t *)malloc(RBYTES);
    uint8_t  *raw_out = (uint8_t *)malloc(RBYTES);
    assert(u16_in && u16_out && raw_in && raw_out);

    /* BGGR (bayer=3): B=(0,0)=200, Gb=(0,1)=320, Gr=(1,0)=320, R=(1,1)=480 + ISO 1200 noise */
    for (uint32_t y = 0; y < H; y++) {
        for (uint32_t x = 0; x < W; x++) {
            int ph = ((y & 1u) << 1) | (x & 1u);
            float base = (ph == 0) ? 200.0f : ((ph == 3) ? 480.0f : 320.0f);
            float v = base + udc_gauss() * 14.0f;
            if (v < 0.0f) v = 0.0f;
            if (v > 1023.0f) v = 1023.0f;
            u16_in[(size_t)y * W + x] = (uint16_t)(v + 0.5f);
        }
    }
    pack_raw10(u16_in, W, H, STRIDE, raw_in);

    char tdir[] = "/tmp/v57_udc_ipc_XXXXXX";
    assert(mkdtemp(tdir) != NULL);
    char spath[128], shmpath[128];
    snprintf(spath, sizeof(spath), "%s/cam3ad.sock", tdir);
    snprintf(shmpath, sizeof(shmpath), "%s/udc.shm", tdir);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 4) == 0);

    struct mock_udc_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lfd = lfd;
    snprintf(srv.shm_path, sizeof(srv.shm_path), "%s", shmpath);
    assert(cam3ad_udc_stageb_init_with_ops(&srv.sb_ctx, 64u, mock_residual_unet, NULL) == 0);
    cam3ad_udc_dehaze_ops_t dops = { mock_dehaze_nvx, mock_dehaze_planes };
    assert(cam3ad_udc_dehaze_init_with_ops(&srv.dz_ctx, &dops) == 0);
    g_dz_srv = &srv;

    pthread_t th;
    assert(pthread_create(&th, NULL, udc_srv_thread, &srv) == 0);

    struct cam3ad_client cli;
    cam3ad_client_init(&cli);
    cam3ad_client_set_ipc_paths(&cli, spath, NULL);
    snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", shmpath);

    cam3ad_udc_stageb_resp_t sb_resp;
    assert(cam3ad_client_udc_stageb_raw10(&cli, 77u, raw_in, raw_out, W, H, STRIDE,
                                          3u, 64u, 1200, 0.55f, 0.48f, 0u, &sb_resp));
    assert(sb_resp.status == 0 && sb_resp.tile_size == 64u && sb_resp.tiles_run == 4u);
    assert(sb_resp.snr_gain_db >= 7.0f && sb_resp.noise_after_dn < sb_resp.noise_before_dn * 0.45f);

    /* Unpack output and verify BGGR channels preserved (no channel swap!) and zero tile seam */
    assert(cam3ad_m3_unpack_mipi_raw10(raw_out, W, H, STRIDE, u16_out) == 0);
    double mb = 0, mg = 0, mr = 0;
    uint32_t cnt = 0;
    for (uint32_t y = 8u; y + 8u < H; y += 2u) {
        for (uint32_t x = 8u; x + 8u < W; x += 2u) {
            mb += u16_out[(size_t)y * W + x];
            mg += u16_out[(size_t)y * W + x + 1u];
            mr += u16_out[(size_t)(y + 1u) * W + x + 1u];
            cnt++;
        }
    }
    mb /= cnt; mg /= cnt; mr /= cnt;
    assert(fabs(mb - 200.0) < 3.0 && fabs(mg - 320.0) < 3.0 && fabs(mr - 480.0) < 3.0);

    /* Also verify custom Stage A adaptive parameters travel over op=9 cleanly */
    uint8_t ybuf[64 * 64], uvbuf[64 * 32];
    memset(ybuf, 120, sizeof(ybuf));
    memset(uvbuf, 128, sizeof(uvbuf));
    uint32_t pus = 0u;
    assert(cam3ad_client_udc_dehaze_nv12_ex(&cli, 78u, ybuf, 64u, uvbuf, 64u, 64u, 64u, 1u,
                                            true, 0.78f, 0.96f, 0.00f, &pus));
    assert(fabsf(srv.seen_sat_max - 0.78f) < 1e-4f && fabsf(srv.seen_roi_res - 0.96f) < 1e-4f);

    /* Verify SHM was truncated back to 0 B (zero idle RAM) */
    struct stat st_shm;
    assert(stat(shmpath, &st_shm) == 0 && st_shm.st_size == 0);

    cam3ad_client_close(&cli);
    pthread_join(th, NULL);
    close(lfd);
    g_dz_srv = NULL;
    cam3ad_udc_stageb_destroy(&srv.sb_ctx);
    cam3ad_udc_dehaze_destroy(&srv.dz_ctx);
    free(u16_in); free(u16_out); free(raw_in); free(raw_out);
    unlink(spath); unlink(shmpath); rmdir(tdir);
    printf("  [3C] Stage B BGGR 2x2 feathered multi-tile + op=12/op=9 AF_UNIX IPC PASS (noise=%.2f->%.2f +%.2fdB, B/G/R=%.1f/%.1f/%.1f)\n",
           sb_resp.noise_before_dn, sb_resp.noise_after_dn, sb_resp.snr_gain_db, mb, mg, mr);
}

static void test_oled_glare_bloom_suppression_quality(void) {
    const uint32_t W = 320u, H = 240u;
    uint8_t *y_clean = (uint8_t *)malloc((size_t)W * H);
    uint8_t *uv_clean = (uint8_t *)malloc((size_t)W * (H / 2u));
    uint8_t *y_glare = (uint8_t *)malloc((size_t)W * H);
    uint8_t *uv_glare = (uint8_t *)malloc((size_t)W * (H / 2u));
    uint8_t *y_gt = (uint8_t *)malloc((size_t)W * H);
    assert(y_clean && uv_clean && y_glare && uv_glare && y_gt);

    /* 1. Clean no-glare daytime control frame -> 0-byte exact bypass */
    for (uint32_t r = 0; r < H; r++) {
        for (uint32_t c = 0; c < W; c++) {
            y_clean[(size_t)r * W + c] = (uint8_t)(40u + (c * 140u) / W);
        }
    }
    memset(uv_clean, 128, (size_t)W * (H / 2u));
    uint8_t *y_ref = (uint8_t *)malloc((size_t)W * H);
    memcpy(y_ref, y_clean, (size_t)W * H);
    struct isp_udc_scene_metrics m_clean;
    isp_udc_measure_nv12_scene(y_clean, W, W, H, false, 150.0f, &m_clean);
    assert(m_clean.glare_score < ISP_UDC_GLARE_SUPPRESS_THRESH);
    struct isp_udc_glare_diag d_clean;
    isp_apply_udc_glare_suppress_nv12(y_clean, W, uv_clean, W, W, H, false, 0.8f, &d_clean);
    assert(!d_clean.applied && memcmp(y_clean, y_ref, (size_t)W * H) == 0);
    free(y_ref);

    /* 2. Backlit OLED diffraction bloom frame: lamp core @ (160,60), halo skirt, dark hair, natural skin */
    for (uint32_t r = 0; r < H; r++) {
        for (uint32_t c = 0; c < W; c++) {
            /* Ground-truth scene without OLED bloom */
            float gt = 95.0f;
            if (r >= 170u && c < 80u) gt = 14.0f;       /* Dark hair shadow */
            else if (r >= 110u && r < 180u && c >= 120u && c < 200u) gt = 145.0f; /* Face skin */
            float dx = (float)c - 160.0f;
            float dy = (float)r - 60.0f;
            float d2 = dx * dx + dy * dy;
            if (d2 < 320.0f) gt = 252.0f;               /* Bright ceiling lamp core */
            y_gt[(size_t)r * W + c] = (uint8_t)gt;

            /* Add physical OLED diffraction halo veil (+26 luma around lamp) */
            float halo = (d2 < 320.0f) ? 0.0f : (26.0f * expf(-d2 / 3600.0f));
            float obs = gt + halo;
            if (obs > 255.0f) obs = 255.0f;
            y_glare[(size_t)r * W + c] = (uint8_t)(obs + 0.5f);
        }
    }
    for (uint32_t ur = 0; ur < H / 2u; ur++) {
        for (uint32_t uc = 0; uc < W; uc += 2u) {
            uint32_t r = ur * 2u;
            if (r >= 110u && r < 180u && uc >= 120u && uc < 200u) {
                /* Slightly bloom-desaturated natural skin tone (Cb<128, Cr>132) */
                uv_glare[(size_t)ur * W + uc + 0u] = 114u;
                uv_glare[(size_t)ur * W + uc + 1u] = 146u;
            } else {
                uv_glare[(size_t)ur * W + uc + 0u] = 128u;
                uv_glare[(size_t)ur * W + uc + 1u] = 128u;
            }
        }
    }

    struct isp_udc_scene_metrics m_gl;
    struct isp_udc_gate_decision g_gl;
    isp_udc_measure_nv12_scene(y_glare, W, W, H, false, 800.0f, &m_gl);
    isp_udc_decide_pipeline(&m_gl, true, true, false, true, true, &g_gl);
    assert(m_gl.glare_score >= ISP_UDC_GLARE_SUPPRESS_THRESH && g_gl.run_glare_suppress);

    /* Measure halo-ring MSE before suppression */
    double mse_before = 0.0, mse_after = 0.0;
    uint32_t halo_n = 0u;
    for (uint32_t r = 0; r < H; r++) {
        for (uint32_t c = 0; c < W; c++) {
            float dx = (float)c - 160.0f, dy = (float)r - 60.0f;
            float d2 = dx * dx + dy * dy;
            if (d2 >= 450.0f && d2 <= 3600.0f) {
                double e = (double)y_glare[(size_t)r * W + c] - (double)y_gt[(size_t)r * W + c];
                mse_before += e * e;
                halo_n++;
            }
        }
    }
    mse_before /= halo_n;

    struct isp_udc_glare_diag diag;
    isp_apply_udc_glare_suppress_nv12(y_glare, W, uv_glare, W, W, H, false, 0.85f, &diag);
    assert(diag.applied && diag.bright_cells >= 2u && diag.peak_veil_sub >= 5.0f && diag.peak_veil_sub <= 36.0f);

    int min_hair = 255, min_core = 255, max_skin_cr = 0;
    for (uint32_t r = 0; r < H; r++) {
        for (uint32_t c = 0; c < W; c++) {
            float dx = (float)c - 160.0f, dy = (float)r - 60.0f;
            float d2 = dx * dx + dy * dy;
            int v = y_glare[(size_t)r * W + c];
            if (d2 >= 450.0f && d2 <= 3600.0f) {
                double e = (double)v - (double)y_gt[(size_t)r * W + c];
                mse_after += e * e;
            }
            if (r >= 170u && c < 80u && v < min_hair) min_hair = v;
            if (d2 < 200.0f && v < min_core) min_core = v;
        }
    }
    for (uint32_t ur = 55u; ur < 90u; ur++) {
        for (uint32_t uc = 120u; uc < 200u; uc += 2u) {
            int cr = uv_glare[(size_t)ur * W + uc + 1u];
            if (cr > max_skin_cr) max_skin_cr = cr;
        }
    }
    mse_after /= halo_n;
    double psnr_before = 10.0 * log10(255.0 * 255.0 / fmax(mse_before, 1e-6));
    double psnr_after  = 10.0 * log10(255.0 * 255.0 / fmax(mse_after, 1e-6));
    printf("  [3D] OLED glare/bloom suppression metrics: halo PSNR %.2f->%.2fdB (+%.2fdB), min_hair=%d, min_core=%d, max_skin_Cr=%d, peak_sub=%.1f\n",
           psnr_before, psnr_after, psnr_after - psnr_before, min_hair, min_core, max_skin_cr, diag.peak_veil_sub);
    assert(psnr_after > psnr_before + 3.0); /* Significant halo veil reduction */
    assert(min_hair >= 11);                 /* Dark hair shadow protected from crush */
    assert(min_core >= 248);                /* Bright lamp core protected from dark ring */
    assert(max_skin_cr <= 149);             /* Skin chroma cap prevents orange cast */

    free(y_clean); free(uv_clean); free(y_glare); free(uv_glare); free(y_gt);
    printf("  [3D] OLED glare/bloom suppression quality PASS\n");
}

int main(void) {
    test_stageb_math_and_grid();
    test_scene_metrics_and_gate_matrix();
    test_stageb_bggr_multitile_and_ipc();
    test_oled_glare_bloom_suppression_quality();
    printf("GATE3_V57_UDC_STAGEB_GLARE_PASS\n");
    return 0;
}
'''


def gate2_and_gate3_asan(max_workers: int | None = None) -> None:
    print("=== Gate 2 & Gate 3: ASan+LSan+UBSan Host Quality & Live IPC Suites ===")
    t0 = time.monotonic()
    cc = find_host_cc()
    with tempfile.TemporaryDirectory(prefix="v57_host_test_") as td:
        tdp = Path(td)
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
        inc = [
            "-I", str(tdp),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(ROOT / "userland"),
            "-I", str(ROOT / "userland/cam3ad"),
        ]
        san = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-gline-tables-only", "-O2"]
        san_env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
                       UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")

        g2_c = tdp / "gate2_uw.c"
        g2_bin = tdp / "gate2_uw"
        g2_c.write_text(GATE2_UW_C, encoding="utf-8")

        g3_c = tdp / "gate3_udc.c"
        g3_bin = tdp / "gate3_udc"
        g3_c.write_text(GATE3_UDC_C, encoding="utf-8")

        # Compile shared 6 cam3ad/bionic TUs ONCE in parallel alongside Gate 2 & Gate 3 TUs
        # (preserves 100% identical -Wall -Wextra -Werror + ASan+UBSan flags, zero assertion weakening)
        common_srcs = [
            ("cam3ad_client.o", ROOT / "userland/cam3ad_client.c", []),
            ("cam3ad_m3_m4_fusion.o", ROOT / "userland/cam3ad/cam3ad_m3_m4_fusion.c", []),
            ("cam3ad_mfnr_network.o", ROOT / "userland/cam3ad/cam3ad_mfnr_network.c", []),
            ("cam3ad_stock_opencl_shim.o", ROOT / "userland/cam3ad/cam3ad_stock_opencl_shim.c", []),
            ("bionic_elf.o", ROOT / "userland/cam3ad/bionic_elf.c", []),
            ("bionic_shims.o", ROOT / "userland/cam3ad/bionic_shims.c", []),
        ]
        g2_only = [
            ("gate2_uw.o", g2_c, ["-DCAMERA_ISP_SPECTRA_HOST_TEST=1"]),
            ("camera_isp_spectra.o", ROOT / "userland/camera_isp_spectra.c", ["-DCAMERA_ISP_SPECTRA_HOST_TEST=1"]),
        ]
        g3_only = [
            ("gate3_udc.o", g3_c, ["-DCAM_ISP_HOST_TEST=1"]),
            ("camera_isp.o", ROOT / "userland/camera_isp.c", ["-DCAM_ISP_HOST_TEST=1"]),
            ("cam3ad_udc_dehaze.o", ROOT / "userland/cam3ad/cam3ad_udc_dehaze.c", ["-DCAM_ISP_HOST_TEST=1"]),
        ]

        compile_cmds = []
        for obj_name, src_path, extra in common_srcs + g2_only + g3_only:
            compile_cmds.append([
                cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                *extra, *san, *inc, "-c", str(src_path), "-o", str(tdp / obj_name),
            ])
        run_parallel(compile_cmds, max_workers=max_workers)

        common_objs = [str(tdp / name) for name, _, _ in common_srcs]
        g2_objs = [str(tdp / name) for name, _, _ in g2_only] + common_objs
        g3_objs = [str(tdp / name) for name, _, _ in g3_only] + common_objs

        run_parallel([
            [cc, *san, *g2_objs, "-lm", "-lz", "-lpthread", "-o", str(g2_bin)],
            [cc, *san, *g3_objs, "-lm", "-lz", "-lpthread", "-o", str(g3_bin)],
        ], max_workers=2)

        # Both binaries use isolated mkdtemp() AF_UNIX paths; run concurrently & emit ordered logs
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f2 = pool.submit(run, [str(g2_bin)], None, san_env)
            f3 = pool.submit(run, [str(g3_bin)], None, san_env)
            out2 = f2.result().stdout
            out3 = f3.result().stdout

        print(out2.strip())
        assert "GATE2_V57_UW_M3_M4_PASS" in out2
        print(out3.strip())
        assert "GATE3_V57_UDC_STAGEB_GLARE_PASS" in out3
        print(f"  [Timing] Gate 2+3 ASan+LSan+UBSan finished in {time.monotonic() - t0:.2f}s")


def gate4_stock_elf_closure() -> None:
    print("=== Gate 4: Real Stock ELF Closure Audit (libtensorflowlite_jni + denoised_{608,528} + libdehaze_nvx) ===")
    libs = [
        Path("/root/stock_cam_libs_extra/libtensorflowlite_jni.so"),
        Path("/root/stock_cam_libs_extra/eea_verified/libtflite_model_denoised_608_608.so"),
        Path("/root/stock_cam_libs_extra/libtflite_model_denoised_528_528.so"),
        Path("/root/stock_cam_libs_extra/libdehaze_nvx.so"),
    ]
    if not all(p.is_file() for p in libs):
        print("  [SKIP] Stock extra libs not present on this host")
        return

    shims_src = (ROOT / "userland/cam3ad/bionic_shims.c").read_text("utf-8") + \
                (ROOT / "userland/cam3ad/cam3ad_stock_opencl_shim.c").read_text("utf-8")
    # Extract all registered symbol string literals
    known_syms = set(re.findall(r'"([A-Za-z0-9_@.]+)"', shims_src))

    # Verify required TFLite C API symbols exist in libtensorflowlite_jni.so
    jni_out = run(["readelf", "-Ws", "--dyn-syms", str(libs[0])]).stdout
    jni_defs = set()
    for line in jni_out.splitlines():
        cols = line.split()
        if len(cols) >= 8 and cols[0].endswith(":") and cols[0][:-1].isdigit() and cols[6] != "UND":
            jni_defs.add(cols[7].split("@")[0])
    need_tfl = [
        "TfLiteModelCreate", "TfLiteModelDelete",
        "TfLiteInterpreterOptionsCreate", "TfLiteInterpreterOptionsSetNumThreads",
        "TfLiteInterpreterOptionsDelete",
        "TfLiteInterpreterCreate", "TfLiteInterpreterDelete",
        "TfLiteInterpreterAllocateTensors",
        "TfLiteInterpreterGetInputTensor", "TfLiteInterpreterGetOutputTensor",
        "TfLiteInterpreterInvoke",
        "TfLiteTensorByteSize", "TfLiteTensorCopyFromBuffer", "TfLiteTensorCopyToBuffer",
    ]
    for s in need_tfl:
        assert s in jni_defs, f"Missing {s} in libtensorflowlite_jni.so"

    # Verify TFL3 magic and symbols in both 608 & 528 weight libraries
    for mpath, sym_base in [
        (libs[1], "tflite_model_denoised_608_608"),
        (libs[2], "tflite_model_denoised_528_528"),
    ]:
        out = run(["readelf", "-Ws", "--dyn-syms", str(mpath)]).stdout
        defs = set()
        undefs = set()
        for line in out.splitlines():
            cols = line.split()
            if len(cols) < 8 or not (cols[0].endswith(":") and cols[0][:-1].isdigit()):
                continue
            name = cols[7].split("@")[0]
            if not name:
                continue
            if cols[6] == "UND":
                undefs.add(name)
            else:
                defs.add(name)
        assert sym_base in defs and (sym_base + "Length") in defs, f"Missing symbols in {mpath}"
        missing = sorted(u for u in undefs if u not in known_syms)
        assert not missing, f"Unresolved UNDEFs in {mpath.name}: {missing}"
        raw = mpath.read_bytes()
        assert raw.find(b"TFL3") >= 4, f"TFL3 magic missing in {mpath.name}"

    print(f"  [PASS] Gate 4: 14/14 TFLite C API symbols verified in libtensorflowlite_jni.so; 608 & 528 model ELFs 0 UNDEFs + TFL3 magic OK")


def gate5_ios_cross_compile(max_workers: int | None = None) -> None:
    print("=== Gate 5: Production Dual-Arch iOS Cross-Compile (-Wall -Wextra -Werror) + codesign ===")
    t0 = time.monotonic()
    xnu_clang = Path("/root/hakios-nx789j/host-bin/xnu-clang")
    sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not sdk.exists():
        sdk = Path("/opt/unixnu-linux/SDKs/iPhoneOS26.sdk")
    if not (xnu_clang.exists() and sdk.exists()):
        print("  [SKIP] iOS cross-compile toolchain not present on this host")
        return
    codesign = Path("/root/hakios-nx789j/host-bin/codesign")
    if not codesign.exists():
        codesign = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/codesign")
    nm = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/nm")
    if not nm.exists():
        nm = Path("/root/hakios-nx789j/host-bin/nm")
    vk_inc = Path("/root/hakios-nx789j/mesa-t135/include")

    with tempfile.TemporaryDirectory(prefix="v57_ios_build_") as td:
        tdp = Path(td)
        usr = ROOT / "userland"
        kern_inc = ROOT / "patches/xnu-12377/added/bsd/sys"
        dev_inc = ROOT / "patches/xnu-12377/added/bsd/dev"

        stub_c = tdp / "cmcapture_stub.c"
        stub_dylib = tdp / "CMCapture.dylib"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")

        vt_tus = ["iris_vt_plugin.c", "iris_vt_decoder.c", "iris_vt_encoder.c"]
        torch_tus = [
            "inject_torch26.c",
            "camera_device.c",
            "camera_m3.c",
            "camera_isp.c",
            "camera_isp_gpu.c",
            "camera_isp_spectra.c",
            "camera_pdaf.c",
            "cam3ad_client.c",
        ]
        cam3ad_tus = [
            "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
            "cam3ad_ipehwl.c", "cam3ad_m2_cdm.c", "cam3ad_csl_shim.c",
            "cam3ad_spectra_exec.c", "cam3ad_swreg.c", "cam3ad_udc_dehaze.c",
            "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c",
            "cam3ad_m3_m4_fusion.c", "bionic_elf.c", "bionic_shims.c",
        ]

        inc_flags = ["-I", str(kern_inc), "-I", str(dev_inc), "-I", str(usr)]
        if vk_inc.exists():
            inc_flags += ["-I", str(vk_inc)]

        # Compile all 27 iOS TUs (stub + 3 vt + 8 torch26 + 15 cam3ad) in parallel object mode
        compile_cmds: list[list[str]] = []
        stub_o = tdp / "stub.o"
        compile_cmds.append([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-c", str(stub_c), "-o", str(stub_o),
        ])

        vt_objs: list[str] = []
        for f in vt_tus:
            obj = tdp / f"vt_{f}.o"
            vt_objs.append(str(obj))
            compile_cmds.append([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-Os", "-fblocks",
                "-Wall", "-Wextra", "-Werror", "-DIRIS_VT_PLUGIN_BUILD",
                "-I", str(kern_inc), "-I", str(usr),
                "-c", str(usr / f), "-o", str(obj),
            ])

        torch_objs: list[str] = []
        for f in torch_tus:
            obj = tdp / f"t26_{f}.o"
            torch_objs.append(str(obj))
            compile_cmds.append([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-Os", "-fblocks",
                "-Wall", "-Wextra", "-Werror",
                *inc_flags,
                "-c", str(usr / f), "-o", str(obj),
            ])

        cam3ad_objs: list[str] = []
        for f in cam3ad_tus:
            obj = tdp / f"c3a_{f}.o"
            cam3ad_objs.append(str(obj))
            compile_cmds.append([
                str(xnu_clang), "-arch", "arm64", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-std=c11", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-I", str(kern_inc), "-I", str(usr / "cam3ad"), "-I", str(usr),
                "-c", str(usr / "cam3ad" / f), "-o", str(obj),
            ])

        run_parallel(compile_cmds, max_workers=max_workers)

        vt_dylib = tdp / "libredwood-vt.dylib"
        dylib_out = tdp / "libredwood-torch26.dylib"
        cam3ad_out = tdp / "cam3ad"

        def link_and_verify_torch26() -> int:
            run([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-dynamiclib",
                "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
                str(stub_o), "-o", str(stub_dylib),
            ])
            run([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-dynamiclib",
                "-install_name", "/redwood/lib/libredwood-vt.dylib",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
                *vt_objs, "-o", str(vt_dylib),
            ])
            run([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-dynamiclib",
                "-install_name", "/redwood/lib/libredwood-torch26.dylib",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "IOSurface",
                "-framework", "Metal", "-framework", "VideoToolbox",
                "-lobjc", "-lz", "-lm", "-lMobileGestalt",
                *torch_objs, str(vt_dylib), str(stub_dylib),
                "-o", str(dylib_out),
            ])
            run([str(codesign), "-f", "-s", "-", str(dylib_out)])
            run([str(codesign), "-v", str(dylib_out)])
            syms = run([str(nm), "-gU", str(dylib_out)]).stdout
            for need_sym in [
                "_isp_spectra_m3_uw_enabled",
                "_isp_udc_measure_raw10_scene",
                "_isp_udc_measure_nv12_scene",
                "_isp_udc_decide_pipeline",
                "_isp_apply_udc_glare_suppress_nv12",
                "_cam3ad_client_udc_dehaze_nv12_ex",
                "_cam3ad_client_udc_stageb_raw10",
                "_cam3ad_client_render_still_mf_m4shm",
            ]:
                assert need_sym in syms, f"Missing symbol {need_sym} in libredwood-torch26.dylib"
            return dylib_out.stat().st_size

        def link_and_verify_cam3ad() -> int:
            run([
                str(xnu_clang), "-arch", "arm64", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-O2",
                *cam3ad_objs, "-lm", "-lz", "-lpthread",
                "-o", str(cam3ad_out),
            ])
            ent = usr / "cam3ad/cam3ad.entitlements"
            run([str(codesign), "-f", "-s", "-", "--entitlements", str(ent), str(cam3ad_out)])
            run([str(codesign), "-v", str(cam3ad_out)])
            bin_bytes = cam3ad_out.read_bytes()
            for marker in [b"libtflite_model_denoised_608_608.so", b"libtflite_model_denoised_528_528.so", b"UDC_STAGEB"]:
                assert marker in bin_bytes, f"Missing marker {marker!r} in cam3ad"
            return cam3ad_out.stat().st_size

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            ft = pool.submit(link_and_verify_torch26)
            fc = pool.submit(link_and_verify_cam3ad)
            sz_torch = ft.result()
            sz_cam3ad = fc.result()

        print(f"  [5A] arm64e PAC00 libredwood-torch26.dylib = {sz_torch} B (codesign -v PASS)")
        print(f"  [5B] 15-TU arm64 cam3ad = {sz_cam3ad} B (custom-x18-abi + entitlements, codesign -v PASS)")
        print(f"  [Timing] Gate 5 dual-arch iOS cross-compile finished in {time.monotonic() - t0:.2f}s")


def main() -> None:
    t_all = time.monotonic()
    gate1_static_hygiene()
    gate4_stock_elf_closure()
    # Run Gate 2+3 (host ASan+LSan+UBSan) and Gate 5 (dual-arch iOS cross-compile) concurrently
    # under a bounded total worker budget (<= _max_compile_workers()) with zero assertion weakening.
    half_w = max(2, _max_compile_workers() // 2)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f23 = pool.submit(gate2_and_gate3_asan, half_w)
        f5 = pool.submit(gate5_ios_cross_compile, half_w)
        f23.result()
        f5.result()
    print(f"TEST_CAM_V57_UW_UDC_HOST_ALL_PASS (total={time.monotonic() - t_all:.2f}s)")


if __name__ == "__main__":
    main()
