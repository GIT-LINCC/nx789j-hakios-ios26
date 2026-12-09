#!/usr/bin/env python3
"""
Host & Cross-Compile End-to-End Verification Suite for M3+M4 Multi-Frame Fusion:
  - Gate 1: Pure LF (CR=0), forbidden-token hygiene, opcode non-overlap (9/10/11 > 8), M2/M4 isolation
  - Gate 2: C11 (ASan+LSan+UBSan) & C++17 (-Werror) ABI, Jetsam Zero-Kill budget matrix (<384 MiB Soft),
            OpenCL SVM OOM cap & 0-leak invariant, bit-exact MIPI RAW10 round-trip, post-M3->M4 handoff,
            end-to-end orchestrator ordering, and live AF_UNIX CAM3AD_OP_UDC_DEHAZE strided IPC test
  - Gate 3: Offline Low-Light Night MFNR Golden Metrics (real OV50E40 12MP 4096x3072 bursts + moving
            ghost rejection + 16/16 hot-pixel DPC + NV12 PSNR/SSIM/CIEDE2000)
  - Gate 4: Offline Bright/Night DeghostHDR (4N+2S, 4x & 8x HDR gain) Golden Metrics (real OV50E40 12MP
            highlight recovery >=85%, dual-short deghosting, shadow SNR gain, peak SVM <150 MiB, 0 leaks)
  - Gate 5: arm64 cam3ad (14-TU -Werror + custom-x18-abi entitlement + codesign -v) & arm64e cam3ad_client.o
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile

FORBIDDEN_TOKEN = "anni" + "bale"

M3F_FILES = [
    "userland/cam3ad/cam3ad_m3_m4_fusion.h",
    "userland/cam3ad/cam3ad_m3_m4_fusion.c",
    "userland/cam3ad/cam3ad_stock_opencl_shim.h",
    "userland/cam3ad/cam3ad_stock_opencl_shim.c",
    "userland/cam3ad/cam3ad_stock_opencl_hdr_kernels.inc",
    "userland/cam3ad/cam3ad_main.c",
    "userland/cam3ad_client.h",
    "userland/cam3ad_client.c",
    "docs/M3_M4_MULTIFRAME_FUSION_DESIGN.md",
]


def find_host_compilers(primary_cc: str) -> list[tuple[str, str]]:
    """Return available (label, path) C compilers for dual-toolchain sanitizer verification."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    candidates = [
        (pathlib.Path(primary_cc).name, primary_cc),
        ("gcc", shutil.which("gcc") or "/usr/bin/gcc"),
    ]
    for label, path in candidates:
        resolved = shutil.which(path) or (path if pathlib.Path(path).is_file() else "")
        if not resolved:
            continue
        real = str(pathlib.Path(resolved).resolve())
        if real in seen:
            continue
        seen.add(real)
        out.append((label, resolved))
    return out


def wrap_setarch_r(cmd: list[str]) -> list[str]:
    """Wrap Linux TSan execution with setarch <arch> -R to avoid Linux 6.6 high-entropy ASLR shadow conflicts."""
    if sys.platform.startswith("linux"):
        sa = shutil.which("setarch")
        if sa:
            return [sa, platform.machine(), "-R", *cmd]
    return cmd

ISOLATED_M2_M4_HEADERS = [
    "cam3ad_m2_cdm.h",
    "cam3ad_ofehwl.h",
    "cam3ad_ipehwl.h",
    "cam3ad_csl_shim.h",
]


def gate1_hygiene_and_isolation(repo: pathlib.Path) -> None:
    for rel in M3F_FILES:
        fp = repo / rel
        assert fp.is_file(), f"Missing required M3+M4 file: {rel}"
        raw = fp.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel} (must be pure LF)"
        assert FORBIDDEN_TOKEN.encode() not in raw.lower(), f"Forbidden token in {rel}"

    hdr_txt = (repo / "userland/cam3ad/cam3ad_m3_m4_fusion.h").read_text(encoding="utf-8")
    src_txt = (repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c").read_text(encoding="utf-8")
    assert "#define CAM3AD_OP_UDC_DEHAZE       9u" in hdr_txt, "Opcode 9 mismatch"
    assert "#define CAM3AD_OP_RENDER_STILL_MF  10u" in hdr_txt, "Opcode 10 mismatch"
    assert "#define CAM3AD_OP_M3_STATUS        11u" in hdr_txt, "Opcode 11 mismatch"

    for iso in ISOLATED_M2_M4_HEADERS:
        assert iso not in hdr_txt, f"cam3ad_m3_m4_fusion.h must not depend on {iso}"
        assert iso not in src_txt, f"cam3ad_m3_m4_fusion.c must not depend on {iso}"

    print(f"  [PASS] Gate 1 Hygiene & Isolation: {len(M3F_FILES)} files pure LF (CR=0), opcodes 9/10/11 non-overlapping, 0 M2/M4 header coupling")


CPP_ABI_TEST = r"""
#include "cam3ad_m3_m4_fusion.h"
#include <cstdio>
int main() {
    static_assert(sizeof(cam3ad_udc_dehaze_req_t) == 64u, "udc req");
    static_assert(sizeof(cam3ad_udc_dehaze_resp_t) == 32u, "udc resp");
    static_assert(sizeof(cam3ad_m3_mf_frame_slot_t) == 32u, "slot");
    static_assert(sizeof(cam3ad_m3_mf_req_t) == 384u, "mf req");
    static_assert(sizeof(cam3ad_m3_mf_resp_t) == 96u, "mf resp");
    static_assert(sizeof(cam3ad_m3_status_resp_t) == 64u, "status resp");
    static_assert(CAM3AD_OP_UDC_DEHAZE == 9u, "op9");
    static_assert(CAM3AD_OP_RENDER_STILL_MF == 10u, "op10");
    static_assert(CAM3AD_OP_M3_STATUS == 11u, "op11");
    std::printf("CPP17_ABI_OK\n");
    return 0;
}
"""

C_HARNESS_SRC = r"""
#define _POSIX_C_SOURCE 200809L
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"
#include "cam3ad_client.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef void *(*cl_svm_alloc_t)(void *, uint64_t, size_t, uint32_t);
typedef void  (*cl_svm_free_t)(void *, void *);

/* ---- Lightweight Deterministic Bayer RGGB -> sRGB -> BT.601 NV12 + Quality Metrics (PSNR, SSIM, CIEDE2000) ---- */
static inline float clampf01(float v) { return (v < 0.0f) ? 0.0f : ((v > 1.0f) ? 1.0f : v); }
static inline float srgb_gamma(float x) {
    x = clampf01(x);
    return (x <= 0.0031308f) ? (12.92f * x) : (1.055f * powf(x, 1.0f / 2.4f) - 0.055f);
}

static void bayer_rggb_to_nv12(const uint16_t *raw, uint32_t w, uint32_t h,
                               float bl, float wl, const float wb[3], float exposure_gain,
                               uint8_t *out_y, uint8_t *out_uv)
{
    const float inv_rng = 1.0f / fmaxf(wl - bl, 1.0f);
    const uint32_t w2 = w / 2u, h2 = h / 2u;
    for (uint32_t by = 0u; by < h2; by++) {
        for (uint32_t bx = 0u; bx < w2; bx++) {
            const uint32_t y0 = by * 2u, x0 = bx * 2u;
            float r  = fmaxf((float)raw[(size_t)y0 * w + x0] - bl, 0.0f) * inv_rng * wb[0] * exposure_gain;
            float gr = fmaxf((float)raw[(size_t)y0 * w + x0 + 1u] - bl, 0.0f) * inv_rng * wb[1] * exposure_gain;
            float gb = fmaxf((float)raw[(size_t)(y0 + 1u) * w + x0] - bl, 0.0f) * inv_rng * wb[1] * exposure_gain;
            float b  = fmaxf((float)raw[(size_t)(y0 + 1u) * w + x0 + 1u] - bl, 0.0f) * inv_rng * wb[2] * exposure_gain;
            float g  = 0.5f * (gr + gb);

            /* Stock OV50E40 D65 CCM */
            float rc = clampf01( 1.696336f * r - 0.640615f * g - 0.055722f * b);
            float gc = clampf01(-0.380870f * r + 1.731415f * g - 0.350545f * b);
            float bc = clampf01(-0.051131f * r - 0.701524f * g + 1.752656f * b);

            float rs = srgb_gamma(rc) * 255.0f;
            float gs = srgb_gamma(gc) * 255.0f;
            float bs = srgb_gamma(bc) * 255.0f;

            float yv = 0.299f * rs + 0.587f * gs + 0.114f * bs;
            float uv = -0.168736f * rs - 0.331264f * gs + 0.5f * bs + 128.0f;
            float vv =  0.5f * rs - 0.418688f * gs - 0.081312f * bs + 128.0f;

            uint8_t y8 = (uint8_t)fminf(fmaxf(yv + 0.5f, 0.0f), 255.0f);
            uint8_t u8 = (uint8_t)fminf(fmaxf(uv + 0.5f, 0.0f), 255.0f);
            uint8_t v8 = (uint8_t)fminf(fmaxf(vv + 0.5f, 0.0f), 255.0f);

            /* Preserve fine 1px luma detail via per-pixel G/R/B ratio */
            float lum_base = fmaxf(0.299f * r + 0.587f * g + 0.114f * b, 1e-4f);
            float p4[4] = { r, gr, gb, b };
            int dy4[4] = { 0, 0, 1, 1 }, dx4[4] = { 0, 1, 0, 1 };
            for (int k = 0; k < 4; k++) {
                float ratio = fminf(fmaxf(p4[k] / lum_base, 0.65f), 1.45f);
                float py = yv * powf(ratio, 0.25f);
                out_y[(size_t)(y0 + (uint32_t)dy4[k]) * w + (x0 + (uint32_t)dx4[k])] =
                    (uint8_t)fminf(fmaxf(py + 0.5f, 0.0f), 255.0f);
            }
            (void)y8;
            out_uv[(size_t)by * w + bx * 2u + 0u] = u8;
            out_uv[(size_t)by * w + bx * 2u + 1u] = v8;
        }
    }
}

static void rgb_to_lab(float r8, float g8, float b8, double *L, double *a, double *b)
{
    double rgb[3] = { r8 / 255.0, g8 / 255.0, b8 / 255.0 };
    for (int i = 0; i < 3; i++) {
        rgb[i] = (rgb[i] <= 0.04045) ? (rgb[i] / 12.92) : pow((rgb[i] + 0.055) / 1.055, 2.4);
    }
    double X = (0.4124564 * rgb[0] + 0.3575761 * rgb[1] + 0.1804375 * rgb[2]) / 0.95047;
    double Y = (0.2126729 * rgb[0] + 0.7151522 * rgb[1] + 0.0721750 * rgb[2]) / 1.00000;
    double Z = (0.0193339 * rgb[0] + 0.1191920 * rgb[1] + 0.9503041 * rgb[2]) / 1.08883;
    double xyz[3] = { X, Y, Z };
    for (int i = 0; i < 3; i++) {
        xyz[i] = (xyz[i] > 0.008856) ? cbrt(xyz[i]) : (7.787 * xyz[i] + 16.0 / 116.0);
    }
    *L = 116.0 * xyz[1] - 16.0;
    *a = 500.0 * (xyz[0] - xyz[1]);
    *b = 200.0 * (xyz[1] - xyz[2]);
}

static double ciede2000(double L1, double a1, double b1, double L2, double a2, double b2)
{
    const double pi = 3.14159265358979323846;
    double C1 = sqrt(a1 * a1 + b1 * b1), C2 = sqrt(a2 * a2 + b2 * b2);
    double Cb = 0.5 * (C1 + C2);
    double Cb7 = pow(Cb, 7.0);
    double G = 0.5 * (1.0 - sqrt(Cb7 / (Cb7 + pow(25.0, 7.0))));
    double a1p = (1.0 + G) * a1, a2p = (1.0 + G) * a2;
    double C1p = sqrt(a1p * a1p + b1 * b1), C2p = sqrt(a2p * a2p + b2 * b2);
    double h1p = (C1p < 1e-9) ? 0.0 : fmod(atan2(b1, a1p) * 180.0 / pi + 360.0, 360.0);
    double h2p = (C2p < 1e-9) ? 0.0 : fmod(atan2(b2, a2p) * 180.0 / pi + 360.0, 360.0);
    double dLp = L2 - L1, dCp = C2p - C1p;
    double dhp = 0.0;
    if (C1p * C2p > 1e-9) {
        double d = h2p - h1p;
        if (fabs(d) <= 180.0) dhp = d;
        else if (d > 180.0) dhp = d - 360.0;
        else dhp = d + 360.0;
    }
    double dHp = 2.0 * sqrt(C1p * C2p) * sin((dhp * 0.5) * pi / 180.0);
    double Lbp = 0.5 * (L1 + L2), Cbp = 0.5 * (C1p + C2p);
    double hbp = h1p + h2p;
    if (C1p * C2p > 1e-9) {
        if (fabs(h1p - h2p) <= 180.0) hbp = 0.5 * (h1p + h2p);
        else if (h1p + h2p < 360.0) hbp = 0.5 * (h1p + h2p + 360.0);
        else hbp = 0.5 * (h1p + h2p - 360.0);
    }
    double T = 1.0 - 0.17 * cos((hbp - 30.0) * pi / 180.0) + 0.24 * cos((2.0 * hbp) * pi / 180.0) +
               0.32 * cos((3.0 * hbp + 6.0) * pi / 180.0) - 0.20 * cos((4.0 * hbp - 63.0) * pi / 180.0);
    double dtheta = 30.0 * exp(-pow((hbp - 275.0) / 25.0, 2.0));
    double Cbp7 = pow(Cbp, 7.0);
    double Rc = 2.0 * sqrt(Cbp7 / (Cbp7 + pow(25.0, 7.0)));
    double L50 = Lbp - 50.0;
    double Sl = 1.0 + (0.015 * L50 * L50) / sqrt(20.0 + L50 * L50);
    double Sc = 1.0 + 0.045 * Cbp;
    double Sh = 1.0 + 0.015 * Cbp * T;
    double Rt = -sin(2.0 * dtheta * pi / 180.0) * Rc;
    double tL = dLp / Sl, tC = dCp / Sc, tH = dHp / Sh;
    return sqrt(tL * tL + tC * tC + tH * tH + Rt * tC * tH);
}

typedef struct {
    double psnr_y;
    double ssim_y;
    double de00;
} nv12_metrics_t;

static nv12_metrics_t compute_nv12_metrics_roi(
    const uint8_t *y_a, const uint8_t *uv_a,
    const uint8_t *y_b, const uint8_t *uv_b,
    uint32_t w, uint32_t x0, uint32_t y0, uint32_t rw, uint32_t rh)
{
    nv12_metrics_t m = { 0.0, 0.0, 0.0 };
    double mse = 0.0;
    uint64_t cnt = 0ULL;
    for (uint32_t y = y0; y < y0 + rh; y++) {
        for (uint32_t x = x0; x < x0 + rw; x++) {
            double d = (double)y_a[(size_t)y * w + x] - (double)y_b[(size_t)y * w + x];
            mse += d * d;
            cnt++;
        }
    }
    mse /= (double)(cnt > 0ULL ? cnt : 1ULL);
    m.psnr_y = (mse > 1e-9) ? (10.0 * log10((255.0 * 255.0) / mse)) : 99.0;

    /* 8x8 block SSIM over ROI */
    const double C1 = (0.01 * 255.0) * (0.01 * 255.0);
    const double C2 = (0.03 * 255.0) * (0.03 * 255.0);
    double ssim_sum = 0.0;
    uint64_t blk_cnt = 0ULL;
    for (uint32_t y = y0; y + 8u <= y0 + rh; y += 8u) {
        for (uint32_t x = x0; x + 8u <= x0 + rw; x += 8u) {
            double ma = 0.0, mb = 0.0;
            for (uint32_t dy = 0u; dy < 8u; dy++) {
                for (uint32_t dx = 0u; dx < 8u; dx++) {
                    ma += (double)y_a[(size_t)(y + dy) * w + (x + dx)];
                    mb += (double)y_b[(size_t)(y + dy) * w + (x + dx)];
                }
            }
            ma /= 64.0; mb /= 64.0;
            double va = 0.0, vb = 0.0, cov = 0.0;
            for (uint32_t dy = 0u; dy < 8u; dy++) {
                for (uint32_t dx = 0u; dx < 8u; dx++) {
                    double da = (double)y_a[(size_t)(y + dy) * w + (x + dx)] - ma;
                    double db = (double)y_b[(size_t)(y + dy) * w + (x + dx)] - mb;
                    va += da * da; vb += db * db; cov += da * db;
                }
            }
            va /= 63.0; vb /= 63.0; cov /= 63.0;
            ssim_sum += ((2.0 * ma * mb + C1) * (2.0 * cov + C2)) /
                        ((ma * ma + mb * mb + C1) * (va + vb + C2));
            blk_cnt++;
        }
    }
    m.ssim_y = (blk_cnt > 0ULL) ? (ssim_sum / (double)blk_cnt) : 1.0;

    /* Mean color shift CIEDE2000 over 32x32 averaged patches (measures true color-cast, not single-pixel noise) */
    double de_sum = 0.0;
    uint64_t de_cnt = 0ULL;
    const uint32_t ps = 32u;
    for (uint32_t y = y0; y + ps <= y0 + rh; y += ps) {
        for (uint32_t x = x0; x + ps <= x0 + rw; x += ps) {
            double ya = 0.0, ua = 0.0, va = 0.0, yb = 0.0, ub = 0.0, vb = 0.0;
            uint64_t pn = 0ULL;
            for (uint32_t dy = 0u; dy < ps; dy += 2u) {
                for (uint32_t dx = 0u; dx < ps; dx += 2u) {
                    uint32_t py = y + dy, px = x + dx;
                    ya += (double)y_a[(size_t)py * w + px];
                    ua += (double)uv_a[(size_t)(py / 2u) * w + (px & ~1u) + 0u] - 128.0;
                    va += (double)uv_a[(size_t)(py / 2u) * w + (px & ~1u) + 1u] - 128.0;
                    yb += (double)y_b[(size_t)py * w + px];
                    ub += (double)uv_b[(size_t)(py / 2u) * w + (px & ~1u) + 0u] - 128.0;
                    vb += (double)uv_b[(size_t)(py / 2u) * w + (px & ~1u) + 1u] - 128.0;
                    pn++;
                }
            }
            ya /= (double)pn; ua /= (double)pn; va /= (double)pn;
            yb /= (double)pn; ub /= (double)pn; vb /= (double)pn;
            float ra = (float)fmin(fmax(ya + 1.402 * va, 0.0), 255.0);
            float ga = (float)fmin(fmax(ya - 0.344136 * ua - 0.714136 * va, 0.0), 255.0);
            float ba = (float)fmin(fmax(ya + 1.772 * ua, 0.0), 255.0);
            float rb = (float)fmin(fmax(yb + 1.402 * vb, 0.0), 255.0);
            float gb = (float)fmin(fmax(yb - 0.344136 * ub - 0.714136 * vb, 0.0), 255.0);
            float bb = (float)fmin(fmax(yb + 1.772 * ub, 0.0), 255.0);
            double L1, a1, b1, L2, a2, b2;
            rgb_to_lab(ra, ga, ba, &L1, &a1, &b1);
            rgb_to_lab(rb, gb, bb, &L2, &a2, &b2);
            de_sum += ciede2000(L1, a1, b1, L2, a2, b2);
            de_cnt++;
        }
    }
    m.de00 = (de_cnt > 0ULL) ? (de_sum / (double)de_cnt) : 0.0;
    return m;
}

/* ---- Gate 2A..2E: Jetsam Matrix + OpenCL Cap + RAW10 Round-Trip + Handoff + Orchestrator ---- */
typedef struct {
    int seq_log[16];
    int seq_n;
    bool m4_warm;
    uint32_t rss_kb;
    float last_eff_gain;
    float last_eff_drc;
    uint32_t last_raw_bytes;
} spy_ctx_t;

static uint32_t spy_get_rss(void *u) { return ((spy_ctx_t *)u)->rss_kb; }
static bool spy_is_warm(void *u) { return ((spy_ctx_t *)u)->m4_warm; }
static int spy_park_m4(void *u) {
    spy_ctx_t *s = (spy_ctx_t *)u;
    s->seq_log[s->seq_n++] = 1;
    s->m4_warm = false;
    if (s->rss_kb > 125u * 1024u) s->rss_kb -= 125u * 1024u;
    return 0;
}
static void spy_release_shm(void *u) {
    spy_ctx_t *s = (spy_ctx_t *)u;
    s->seq_log[s->seq_n++] = 2;
}
static int spy_render_m4(void *u, const cam3ad_m3_mf_req_t *req, const cam3ad_m3_m4_handoff_t *h,
                         const uint8_t *fused_raw10, uint32_t raw_bytes,
                         uint8_t *nv12_out, uint32_t nv12_cap,
                         uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
    spy_ctx_t *s = (spy_ctx_t *)u;
    s->seq_log[s->seq_n++] = 3;
    s->last_eff_gain = h->eff_sensor_gain;
    s->last_eff_drc = h->eff_drc_gain;
    s->last_raw_bytes = raw_bytes;
    uint32_t need = req->width * req->height * 3u / 2u;
    if (nv12_cap < need || fused_raw10 == NULL) return -1;
    memset(nv12_out, 0x80, need);
    nv12_out[0] = fused_raw10[0];
    *out_bytes = need;
    *out_stride = req->width;
    *out_fmt = 3u;
    return 0;
}

/* ---- Gate 2F: AF_UNIX UDC Dehaze IPC Server Thread ---- */
typedef struct {
    char sock_path[128];
    char shm_path[128];
    int  fail_second;
    int  ready_fd;
} udc_srv_arg_t;

static int rd_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0u) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return -1;
        p += (size_t)r; n -= (size_t)r;
    }
    return 0;
}
static int wr_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0u) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += (size_t)w; n -= (size_t)w;
    }
    return 0;
}

static void *udc_mock_server_thread(void *arg)
{
    udc_srv_arg_t *a = (udc_srv_arg_t *)arg;
    unlink(a->sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, a->sock_path, sizeof(addr.sun_path) - 1u);
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 2) == 0);
    char go = '1';
    assert(write(a->ready_fd, &go, 1) == 1);

    for (int call = 0; call < 2; call++) {
        int cfd = accept(lfd, NULL, NULL);
        assert(cfd >= 0);
        cam3ad_msg_hdr_t hdr;
        assert(rd_all(cfd, &hdr, sizeof(hdr)) == 0);
        assert(hdr.magic == CAM3AD_MAGIC && hdr.op == CAM3AD_OP_UDC_DEHAZE &&
               hdr.payload_bytes == sizeof(cam3ad_udc_dehaze_req_t));
        cam3ad_udc_dehaze_req_t req;
        assert(rd_all(cfd, &req, sizeof(req)) == 0);

        cam3ad_udc_dehaze_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        if (call == 0) {
            int fd = open(a->shm_path, O_RDWR);
            assert(fd >= 0);
            uint8_t *m = (uint8_t *)mmap(NULL, req.total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            assert(m != MAP_FAILED);
            for (uint32_t i = 0u; i < req.width * req.height; i++) {
                m[i] = (uint8_t)((m[i] + 17u) & 0xFFu);
            }
            munmap(m, req.total_bytes);
            close(fd);
            resp.status = 0;
            resp.proc_us = 1234u;
            resp.used_stock_so = 1u;
            resp.frames_processed = 1u;
        } else {
            resp.status = -3;
            resp.used_stock_so = 0u;
        }
        cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_DEHAZE, sizeof(resp) };
        assert(wr_all(cfd, &rh, sizeof(rh)) == 0 && wr_all(cfd, &resp, sizeof(resp)) == 0);
        close(cfd);
    }
    close(lfd);
    unlink(a->sock_path);
    return NULL;
}

static void run_gate2_tests(void)
{
    /* 2A: Jetsam Zero-Kill Budget Matrix (4096x3072 12MP across 7 RSS levels x 2 warm states x 6 routes) */
    const uint32_t rss_levels_mb[] = { 80u, 140u, 190u, 230u, 260u, 300u, 320u };
    const struct { uint32_t nn, ns; cam3ad_m3_route_t rt; } cases[] = {
        { 1u, 0u, CAM3AD_M3_ROUTE_BYPASS_1F },
        { 1u, 0u, CAM3AD_M3_ROUTE_STAGE1_AI_1F },
        { 4u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR },
        { 6u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR },
        { 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR },
        { 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR },
    };
    int total_plans = 0;
    for (size_t ri = 0; ri < sizeof(rss_levels_mb)/sizeof(rss_levels_mb[0]); ri++) {
        for (int wm = 0; wm <= 1; wm++) {
            for (size_t ci = 0; ci < sizeof(cases)/sizeof(cases[0]); ci++) {
                cam3ad_m3_jetsam_plan_t p;
                assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, cases[ci].nn, cases[ci].ns,
                       cases[ci].rt, rss_levels_mb[ri] * 1024u, wm != 0, 384u, 512u, &p) == 0);
                assert(p.within_soft_limit && p.within_hard_limit);
                assert(p.predicted_peak_mb <= 384u);
                total_plans++;
            }
        }
    }
    /* Specific golden budget spot-checks */
    cam3ad_m3_jetsam_plan_t p8, pdg, p8_hi, pdg_hi;
    assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR, 190u * 1024u, true, 384u, 512u, &p8) == 0);
    assert(p8.need_park_m4_warm && p8.eff_normal_frames == 8u && p8.predicted_peak_mb == 366u);
    assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR, 190u * 1024u, true, 384u, 512u, &pdg) == 0);
    assert(pdg.need_park_m4_warm && pdg.route == CAM3AD_M3_ROUTE_STAGE3_HDR && pdg.eff_normal_frames == 4u && pdg.eff_short_frames == 1u && pdg.predicted_peak_mb <= 367u && pdg.ocl_mem_limit_bytes >= 128ULL * 1024ULL * 1024ULL);
    assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR, 230u * 1024u, true, 384u, 512u, &p8_hi) == 0);
    assert(p8_hi.frames_capped && p8_hi.eff_normal_frames == 6u && p8_hi.predicted_peak_mb == 358u);
    assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR, 230u * 1024u, true, 384u, 512u, &pdg_hi) == 0);
    assert(pdg_hi.frames_capped && pdg_hi.route == CAM3AD_M3_ROUTE_STAGE3_HDR && pdg_hi.eff_normal_frames == 3u && pdg_hi.eff_short_frames == 1u && pdg_hi.predicted_peak_mb <= 367u && pdg_hi.ocl_mem_limit_bytes >= 128ULL * 1024ULL * 1024ULL);

    /* 2B: OpenCL SVM hard memory cap & OOM guard */
    cam3ad_stock_opencl_reset_stats();
    cam3ad_stock_opencl_set_mem_limit(4u * 1024u * 1024u);
    cl_svm_alloc_t fn_alloc = (cl_svm_alloc_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
    cl_svm_free_t  fn_free  = (cl_svm_free_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
    assert(fn_alloc != NULL && fn_free != NULL);
    void *oom_p = fn_alloc(NULL, 0u, 6u * 1024u * 1024u, 64u);
    assert(oom_p == NULL);
    void *ok_p = fn_alloc(NULL, 0u, 2u * 1024u * 1024u, 64u);
    assert(ok_p != NULL);
    cam3ad_stock_opencl_stats_t os;
    cam3ad_stock_opencl_get_stats(&os);
    assert(os.mem_rejects_oom == 1u && os.svm_live_bytes == 2u * 1024u * 1024u);
    fn_free(NULL, ok_p);
    cam3ad_stock_opencl_get_stats(&os);
    assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);
    cam3ad_stock_opencl_set_mem_limit(0u);

    /* 2C: Bit-exact MIPI RAW10 round-trip across all 1024 DN values */
    const uint32_t RW = 4096u, RH = 32u, RSTR = 5120u;
    uint16_t *u16_in = (uint16_t *)malloc((size_t)RW * RH * sizeof(uint16_t));
    uint16_t *u16_out = (uint16_t *)malloc((size_t)RW * RH * sizeof(uint16_t));
    uint8_t  *r10 = (uint8_t *)malloc((size_t)RSTR * RH);
    assert(u16_in && u16_out && r10);
    for (size_t i = 0u; i < (size_t)RW * RH; i++) u16_in[i] = (uint16_t)(i & 1023u);
    assert(cam3ad_m3_pack_mipi_raw10(u16_in, RW, RH, RSTR, r10) == 0);
    assert(cam3ad_m3_unpack_mipi_raw10(r10, RW, RH, RSTR, u16_out) == 0);
    assert(memcmp(u16_in, u16_out, (size_t)RW * RH * sizeof(uint16_t)) == 0);
    free(u16_in); free(u16_out); free(r10);

    /* 2D: Post-M3 -> M4 handoff math (prevents double-NR & double-LTM) */
    cam3ad_m3_m4_handoff_t hm, hh;
    cam3ad_m3_compute_m4_handoff(CAM3AD_M3_ROUTE_STAGE2_MFNR, 8u, 0u, 16.0f, 1.0f, 2.5f, 1.0f, &hm);
    assert(hm.eff_sensor_gain < 7.0f && fabsf(hm.eff_drc_gain - 2.5f) < 1e-4f && hm.expected_snr_gain_db > 7.0f);
    cam3ad_m3_compute_m4_handoff(CAM3AD_M3_ROUTE_STAGE3_DGHDR, 4u, 2u, 4.0f, 1.0f, 3.0f, 4.0f, &hh);
    assert(hh.eff_sensor_gain < 2.5f && hh.eff_drc_gain <= 1.35f);

    /* 2E: Full orchestrator ordering & flags */
    const uint32_t OW = 128u, OH = 128u, OSTR = 160u;
    const uint32_t slot_b = OSTR * OH;
    uint8_t *shm = (uint8_t *)calloc(4u, slot_b);
    uint8_t *out_nv12 = (uint8_t *)calloc(1u, OW * OH * 3u / 2u);
    uint16_t *tmp16 = (uint16_t *)malloc((size_t)OW * OH * sizeof(uint16_t));
    assert(shm && out_nv12 && tmp16);
    for (uint32_t f = 0u; f < 4u; f++) {
        for (size_t i = 0u; i < (size_t)OW * OH; i++) tmp16[i] = (uint16_t)(200u + ((i + f * 7u) & 15u));
        assert(cam3ad_m3_pack_mipi_raw10(tmp16, OW, OH, OSTR, shm + (size_t)f * slot_b) == 0);
    }
    free(tmp16);
    cam3ad_m3_mf_req_t mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.frame_id = 42ULL; mreq.camera_id = 0u; mreq.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
    mreq.width = OW; mreq.height = OH; mreq.stride = OSTR; mreq.black_level = 64u; mreq.white_level = 1023u;
    mreq.num_normal = 4u; mreq.num_short = 0u; mreq.total_shm_bytes = 4u * slot_b;
    mreq.flags = CAM3AD_M3_MF_F_NIGHT_MODE | CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
    mreq.adrc_gain = 2.0f; mreq.hdr_gain = 1.0f; mreq.wb_r = 1.8f; mreq.wb_g = 1.0f; mreq.wb_b = 1.6f;
    for (uint32_t f = 0u; f < 4u; f++) {
        mreq.slots[f].shm_offset = f * slot_b; mreq.slots[f].byte_length = slot_b;
        mreq.slots[f].sensor_gain = 12.0f; mreq.slots[f].digital_gain = 1.0f; mreq.slots[f].iso = 3200;
    }
    spy_ctx_t spy;
    memset(&spy, 0, sizeof(spy));
    spy.m4_warm = true;
    spy.rss_kb = 365u * 1024u; /* forces park_m4_warm even at 128x128! */
    cam3ad_m3_m4_fusion_ops_t fops;
    memset(&fops, 0, sizeof(fops));
    fops.user_ctx = &spy; fops.get_rss_kb = spy_get_rss; fops.is_m4_warm_active = spy_is_warm;
    fops.park_m4_warm = spy_park_m4; fops.release_mf_shm = spy_release_shm; fops.render_m4_still = spy_render_m4;
    cam3ad_m3_mf_resp_t mresp;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &mreq, shm, 4u * slot_b, out_nv12, OW * OH * 3u / 2u, &mresp) == 0);
    assert(spy.seq_n == 3 && spy.seq_log[0] == 1 && spy.seq_log[1] == 2 && spy.seq_log[2] == 3);
    assert((mresp.resp_flags & CAM3AD_M3_RESP_F_M4_PARKED) != 0u);
    assert((mresp.resp_flags & CAM3AD_M3_RESP_F_SHM_PURGED) != 0u);
    assert((mresp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u);
    assert((mresp.resp_flags & CAM3AD_M3_RESP_F_USED_M4_ICP) != 0u);
    assert((mresp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
    assert(spy.last_eff_gain < 8.0f && fabsf(spy.last_eff_drc - 2.0f) < 1e-4f);
    free(shm); free(out_nv12);

    /* 2F: Live AF_UNIX CAM3AD_OP_UDC_DEHAZE strided IPC test (success + untouched-on-fail) */
    int pfd[2];
    assert(pipe(pfd) == 0);
    udc_srv_arg_t sa;
    memset(&sa, 0, sizeof(sa));
    snprintf(sa.sock_path, sizeof(sa.sock_path), "/tmp/test_udc_%d.sock", (int)getpid());
    snprintf(sa.shm_path, sizeof(sa.shm_path), "/tmp/test_udc_%d.shm", (int)getpid());
    sa.ready_fd = pfd[1];
    pthread_t th;
    assert(pthread_create(&th, NULL, udc_mock_server_thread, &sa) == 0);
    char ch = 0;
    assert(read(pfd[0], &ch, 1) == 1);
    close(pfd[0]); close(pfd[1]);

    struct cam3ad_client cli;
    cam3ad_client_init(&cli);
    cam3ad_client_set_ipc_paths(&cli, sa.sock_path, NULL);
    snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", sa.shm_path);

    const uint32_t UW = 64u, UH = 48u, YSTR = 128u, UVSTR = 96u;
    uint8_t *yp = (uint8_t *)malloc((size_t)YSTR * UH);
    uint8_t *uvp = (uint8_t *)malloc((size_t)UVSTR * (UH / 2u));
    uint8_t *yp_snap = (uint8_t *)malloc((size_t)YSTR * UH);
    assert(yp && uvp && yp_snap);
    for (uint32_t r = 0u; r < UH; r++) {
        for (uint32_t c = 0u; c < YSTR; c++) yp[(size_t)r * YSTR + c] = (uint8_t)((r * 3u + c) & 0xFFu);
    }
    memset(uvp, 128, (size_t)UVSTR * (UH / 2u));
    uint32_t proc_us = 0u;
    assert(cam3ad_client_udc_dehaze_nv12(&cli, 101ULL, yp, YSTR, uvp, UVSTR, UW, UH, 1u, &proc_us));
    assert(proc_us == 1234u && cli.ok_udc_dehaze == 1u);
    /* Active pixels +17, stride padding bytes untouched */
    for (uint32_t r = 0u; r < UH; r++) {
        for (uint32_t c = 0u; c < UW; c++) {
            uint8_t orig = (uint8_t)((r * 3u + c) & 0xFFu);
            assert(yp[(size_t)r * YSTR + c] == (uint8_t)((orig + 17u) & 0xFFu));
        }
        for (uint32_t c = UW; c < YSTR; c++) {
            uint8_t orig = (uint8_t)((r * 3u + c) & 0xFFu);
            assert(yp[(size_t)r * YSTR + c] == orig);
        }
    }
    /* Confirm SHM truncated back to 0 bytes */
    struct stat sb;
    assert(stat(sa.shm_path, &sb) == 0 && sb.st_size == 0);
    /* Second call fails -> caller buffer 100% untouched for instant NEON fallback */
    memcpy(yp_snap, yp, (size_t)YSTR * UH);
    cam3ad_client_close(&cli);
    cam3ad_client_init(&cli);
    cam3ad_client_set_ipc_paths(&cli, sa.sock_path, NULL);
    snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", sa.shm_path);
    assert(!cam3ad_client_udc_dehaze_nv12(&cli, 102ULL, yp, YSTR, uvp, UVSTR, UW, UH, 2u, &proc_us));
    assert(memcmp(yp, yp_snap, (size_t)YSTR * UH) == 0);
    cam3ad_client_close(&cli);
    pthread_join(th, NULL);
    unlink(sa.shm_path);
    free(yp); free(uvp); free(yp_snap);

    /* 2G: Sharpest anchor selection + quality-modulated M4 handoff (prevents shadow under-NR on ghosted bursts!) */
    {
        const uint32_t AW = 128u, AH = 128u;
        uint16_t *af0 = (uint16_t *)malloc((size_t)AW * AH * sizeof(uint16_t));
        uint16_t *af1 = (uint16_t *)malloc((size_t)AW * AH * sizeof(uint16_t));
        assert(af0 && af1);
        for (uint32_t y = 0u; y < AH; y++) {
            for (uint32_t x = 0u; x < AW; x++) {
                uint16_t sharp = (((x >> 2) ^ (y >> 2)) & 1u) ? 560u : 180u;
                uint16_t blur  = (((x >> 2) ^ (y >> 2)) & 1u) ? 400u : 340u;
                af0[(size_t)y * AW + x] = blur;
                af1[(size_t)y * AW + x] = sharp;
            }
        }
        uint16_t *pair[2] = { af0, af1 };
        assert(cam3ad_m3_select_sharpest_anchor(pair, 2u, AW, AH) == 1u);
        uint16_t *tied[2] = { af1, af1 };
        assert(cam3ad_m3_select_sharpest_anchor(tied, 2u, AW, AH) == 0u);
        free(af0); free(af1);

        cam3ad_m3_m4_handoff_t h_ghost, h_clean;
        cam3ad_m3_compute_m4_handoff(CAM3AD_M3_ROUTE_STAGE2_MFNR, 5u, 0u, 4.0f, 1.0f, 1.8f, 1.0f, &h_ghost);
        h_clean = h_ghost;
        cam3ad_m3_raw_quality_t q_ghost, q_clean;
        memset(&q_ghost, 0, sizeof(q_ghost));
        memset(&q_clean, 0, sizeof(q_clean));
        q_ghost.anchor_noise_std = 4.5f; q_ghost.mean_fusion_weight = 0.25f; q_ghost.snr_gain_db = 2.6f;
        q_clean.anchor_noise_std = 4.5f; q_clean.mean_fusion_weight = 0.95f; q_clean.snr_gain_db = 6.2f;
        cam3ad_m3_refine_handoff_from_quality(&h_ghost, CAM3AD_M3_ROUTE_STAGE2_MFNR, 5u, 4.0f, &q_ghost);
        cam3ad_m3_refine_handoff_from_quality(&h_clean, CAM3AD_M3_ROUTE_STAGE2_MFNR, 5u, 4.0f, &q_clean);
        /* Ghosted burst (mean_w=0.25, snr=+2.6dB) must preserve higher M4 ANR gain than clean merge! */
        assert(h_ghost.eff_sensor_gain > 2.8f && h_ghost.eff_sensor_gain <= 4.0f);
        assert(h_clean.eff_sensor_gain < 2.2f && h_ghost.eff_sensor_gain > h_clean.eff_sensor_gain + 0.8f);
    }

    printf("GATE2_PASS plans=%d p8=%uMB pdg=%uMB p8_hi=%uMB(n=%u) pdg_hi=%uMB(s=%u)\n",
           total_plans, p8.predicted_peak_mb, pdg.predicted_peak_mb,
           p8_hi.predicted_peak_mb, p8_hi.eff_normal_frames,
           pdg_hi.predicted_peak_mb, pdg_hi.eff_short_frames);
    fflush(stdout);
}

/* ---- Load real 4096x3072 MIPI RAW10 file if present ---- */
static uint16_t *load_raw10_file_u16(const char *path, uint32_t w, uint32_t h)
{
    const uint32_t stride = (w * 5u) / 4u;
    const size_t raw_bytes = (size_t)stride * (size_t)h;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) return NULL;
    uint8_t *buf = (uint8_t *)malloc(raw_bytes);
    uint16_t *u16 = (uint16_t *)malloc((size_t)w * (size_t)h * sizeof(uint16_t));
    if (!buf || !u16) { free(buf); free(u16); fclose(fp); return NULL; }
    size_t nr = fread(buf, 1u, raw_bytes, fp);
    fclose(fp);
    if (nr != raw_bytes || cam3ad_m3_unpack_mipi_raw10(buf, w, h, stride, u16) != 0) {
        free(buf); free(u16);
        return NULL;
    }
    free(buf);
    return u16;
}

static void run_gate3_and_gate4(const char *real_dir)
{
    const float wb_d65[3] = { 1.85f, 1.0f, 1.55f };
    const float wb4_d65[4] = { 1.85f, 1.0f, 1.0f, 1.55f };

    /* ---- Gate 3A: Real OV50E40 12MP Ultra-Low-Light 8F Night MFNR (if present) ---- */
    int real_8f_tested = 0;
    double real_8f_snr = 0.0, real_8f_de00 = 0.0;
    uint32_t real_8f_svm_kb = 0u, real_8f_ocl = 0u;
    if (real_dir != NULL && real_dir[0] != '\0') {
        const uint32_t W = 4096u, H = 3072u;
        uint16_t *f8[8] = { 0 };
        int ok_cnt = 0;
        for (int i = 0; i < 8; i++) {
            char p[512];
            snprintf(p, sizeof(p), "%s/r0_mfnr_f%d_raw10.bin", real_dir, i);
            f8[i] = load_raw10_file_u16(p, W, H);
            if (f8[i] != NULL) ok_cnt++;
        }
        if (ok_cnt == 8) {
            uint16_t *out = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
            assert(out != NULL);
            cam3ad_stock_opencl_reset_stats();
            cam3ad_m3_raw_quality_t q;
            assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(f8, 8u, W, H, 0, NX_MFNR_MODE_NIGHT, 6400,
                   64.0f, 1023.0f, 0, out, &q) == 0);
            cam3ad_stock_opencl_stats_t os;
            cam3ad_stock_opencl_get_stats(&os);
            assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);
            assert(q.snr_gain_db >= 4.0f);
            assert(q.ocl_svm_peak_kb < 96u * 1024u);

            /* Measure NV12 color stability on center 1024x1024 crop */
            uint8_t *ya = (uint8_t *)malloc((size_t)W * H), *uva = (uint8_t *)malloc((size_t)W * H / 2u);
            uint8_t *yb = (uint8_t *)malloc((size_t)W * H), *uvb = (uint8_t *)malloc((size_t)W * H / 2u);
            assert(ya && uva && yb && uvb);
            bayer_rggb_to_nv12(f8[0], W, H, 64.0f, 1023.0f, wb_d65, 8.0f, ya, uva);
            bayer_rggb_to_nv12(out,   W, H, 64.0f, 1023.0f, wb_d65, 8.0f, yb, uvb);
            nv12_metrics_t nm = compute_nv12_metrics_roi(ya, uva, yb, uvb, W, 1536u, 1024u, 1024u, 1024u);
            real_8f_tested = 1;
            real_8f_snr = q.snr_gain_db;
            real_8f_de00 = nm.de00;
            real_8f_svm_kb = q.ocl_svm_peak_kb;
            real_8f_ocl = q.ocl_dispatches;
            printf("GATE3A_REAL_OV50E40_8F_NIGHT_PASS snr_gain=+%.2fdB std=%.2f->%.2f mean_w=%.3f ghost=%.2f%% svm_peak=%uKB ocl=%u de00=%.2f\n",
                   q.snr_gain_db, q.anchor_noise_std, q.fused_noise_std, q.mean_fusion_weight,
                   q.ghost_rejected_pct, q.ocl_svm_peak_kb, q.ocl_dispatches, nm.de00);
            free(ya); free(uva); free(yb); free(uvb); free(out);
        }
        for (int i = 0; i < 8; i++) free(f8[i]);

        /* ---- Gate 3B: Real OV50E40 12MP Dim-Indoor 5F MFNR (b5_f0..f4) ---- */
        uint16_t *f5[5] = { 0 };
        ok_cnt = 0;
        for (int i = 0; i < 5; i++) {
            char p[512];
            snprintf(p, sizeof(p), "%s/b5_f%d_raw10.bin", real_dir, i);
            f5[i] = load_raw10_file_u16(p, W, H);
            if (f5[i] != NULL) ok_cnt++;
        }
        if (ok_cnt == 5) {
            uint16_t *out = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
            assert(out != NULL);
            cam3ad_stock_opencl_reset_stats();
            cam3ad_m3_raw_quality_t q;
            assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(f5, 5u, W, H, 0, NX_MFNR_MODE_NORMAL, 1600,
                   64.0f, 1023.0f, 0, out, &q) == 0);
            cam3ad_stock_opencl_stats_t os;
            cam3ad_stock_opencl_get_stats(&os);
            printf("GATE3B_REAL_OV50E40_5F_INDOOR_PASS snr_gain=+%.2fdB std=%.2f->%.2f mean_w=%.3f ghost=%.2f%% svm_peak=%uKB ocl=%u\n",
                   q.snr_gain_db, q.anchor_noise_std, q.fused_noise_std, q.mean_fusion_weight,
                   q.ghost_rejected_pct, q.ocl_svm_peak_kb, q.ocl_dispatches);
            fflush(stdout);
            assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);
            /* Real handheld burst with 16-22 DN motion/AE drift: must auto-reject moving tiles while gaining >= +1.2 dB on static regions */
            assert(q.snr_gain_db >= 1.2f && q.ghost_rejected_pct >= 50.0f);
            free(out);
        }
        for (int i = 0; i < 5; i++) free(f5[i]);
    }

    /* ---- Gate 3C: Golden Ground-Truth Low-Light MFNR (8F + Moving Ghost + 16 Hot Pixels + NV12 PSNR/SSIM/CIEDE2000) ---- */
    {
        const uint32_t W = 1024u, H = 768u;
        const size_t npix = (size_t)W * H;
        uint16_t *gt = (uint16_t *)malloc(npix * sizeof(uint16_t));
        uint16_t *f8[8] = { 0 };
        uint16_t *out = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(gt && out);
        for (int f = 0; f < 8; f++) { f8[f] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(f8[f]); }

        uint32_t rng = 0x13572468u;
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                /* Rich textured low-light chart (signal 95..340 DN above BL=64) */
                double s = 145.0 + 55.0 * sin((double)x * 0.015) * cos((double)y * 0.015)
                         + 35.0 * sin((double)x * 0.06 + (double)y * 0.04);
                if (x >= 128u && x < 384u && y >= 128u && y < 384u) s = 180.0; /* flat shadow ROI */
                if (x >= 512u && x < 768u && y >= 256u && y < 512u) {
                    s = 220.0 + ((((x >> 3) + (y >> 3)) & 1u) ? 55.0 : -45.0); /* crisp detail ROI */
                }
                gt[(size_t)y * W + x] = (uint16_t)s;

                for (int f = 0; f < 8; f++) {
                    double base = s;
                    /* Inject moving high-contrast bright ghost in frames 1..7 at [64..192) x [512..640) */
                    if (f >= 1 && x >= 64u && x < 192u && y >= 512u && y < 640u) {
                        base = 620.0;
                    }
                    int n6 = 0;
                    for (int k = 0; k < 6; k++) {
                        rng = rng * 1664525u + 1013904223u;
                        n6 += (int)((rng >> 24) & 31u) - 16;
                    }
                    int v = (int)llround(base) + (n6 * 2) / 3;
                    if (v < 64) v = 64;
                    if (v > 1023) v = 1023;
                    f8[f][(size_t)y * W + x] = (uint16_t)v;
                }
            }
        }
        /* Inject 16 isolated stuck hot pixels (DN=1020) in anchor frame 0 inside flat ROI */
        for (int k = 0; k < 16; k++) {
            uint32_t hx = 160u + (uint32_t)(k % 4) * 40u;
            uint32_t hy = 160u + (uint32_t)(k / 4) * 40u;
            f8[0][(size_t)hy * W + hx] = 1020u;
        }

        cam3ad_stock_opencl_reset_stats();
        cam3ad_m3_raw_quality_t q;
        assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(f8, 8u, W, H, 0, NX_MFNR_MODE_NIGHT, 3200,
               64.0f, 1023.0f, 0, out, &q) == 0);
        cam3ad_stock_opencl_stats_t os;
        cam3ad_stock_opencl_get_stats(&os);
        assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);

        /* Verify 16/16 hot pixels fixed */
        int dpc_fixed = 0;
        for (int k = 0; k < 16; k++) {
            uint32_t hx = 160u + (uint32_t)(k % 4) * 40u;
            uint32_t hy = 160u + (uint32_t)(k / 4) * 40u;
            if (out[(size_t)hy * W + hx] < 300u) dpc_fixed++;
        }
        /* Verify moving-object ghost rejection MAE vs ground truth */
        double ghost_mae_fused = 0.0, ghost_mae_naive = 0.0;
        uint64_t gcnt = 0ULL;
        for (uint32_t y = 528u; y < 624u; y++) {
            for (uint32_t x = 80u; x < 176u; x++) {
                size_t idx = (size_t)y * W + x;
                double naive = 0.0;
                for (int f = 0; f < 8; f++) naive += (double)f8[f][idx];
                naive /= 8.0;
                ghost_mae_fused += fabs((double)out[idx] - (double)gt[idx]);
                ghost_mae_naive += fabs(naive - (double)gt[idx]);
                gcnt++;
            }
        }
        ghost_mae_fused /= (double)gcnt;
        ghost_mae_naive /= (double)gcnt;
        double ghost_suppress_pct = 100.0 * (1.0 - ghost_mae_fused / fmax(ghost_mae_naive, 1.0));

        /* NV12 Golden Metrics: anchor vs GT vs fused vs GT on detail ROI [512..768)x[256..512) */
        uint8_t *yg = (uint8_t *)malloc(npix), *uvg = (uint8_t *)malloc(npix / 2u);
        uint8_t *ya = (uint8_t *)malloc(npix), *uva = (uint8_t *)malloc(npix / 2u);
        uint8_t *yf = (uint8_t *)malloc(npix), *uvf = (uint8_t *)malloc(npix / 2u);
        assert(yg && uvg && ya && uva && yf && uvf);
        bayer_rggb_to_nv12(gt,    W, H, 64.0f, 1023.0f, wb_d65, 2.0f, yg, uvg);
        bayer_rggb_to_nv12(f8[0], W, H, 64.0f, 1023.0f, wb_d65, 2.0f, ya, uva);
        bayer_rggb_to_nv12(out,   W, H, 64.0f, 1023.0f, wb_d65, 2.0f, yf, uvf);
        nv12_metrics_t m_anc = compute_nv12_metrics_roi(yg, uvg, ya, uva, W, 512u, 256u, 256u, 256u);
        nv12_metrics_t m_fus = compute_nv12_metrics_roi(yg, uvg, yf, uvf, W, 512u, 256u, 256u, 256u);

        printf("GATE3C_GOLDEN_8F_MFNR_PASS snr_gain=+%.2fdB dpc=%d/16 ghost_supp=%.1f%%(mae=%.1f_vs_%.1f) "
               "nv12_psnr=%.2f->%.2fdB ssim=%.4f->%.4f de00=%.2f->%.2f ocl=%u\n",
               q.snr_gain_db, dpc_fixed, ghost_suppress_pct, ghost_mae_fused, ghost_mae_naive,
               m_anc.psnr_y, m_fus.psnr_y, m_anc.ssim_y, m_fus.ssim_y, m_anc.de00, m_fus.de00,
               q.ocl_dispatches);
        fflush(stdout);
        assert(q.snr_gain_db >= 6.0f);
        assert(dpc_fixed == 16);
        assert(ghost_suppress_pct >= 85.0);
        assert(m_fus.psnr_y >= m_anc.psnr_y + 4.5);
        assert(m_fus.ssim_y >= 0.96 && m_fus.ssim_y > m_anc.ssim_y);
        assert(m_fus.de00 < 1.5);
        free(yg); free(uvg); free(ya); free(uva); free(yf); free(uvf);
        free(gt); free(out);
        for (int f = 0; f < 8; f++) free(f8[f]);
    }

    /* ---- Gate 3D: Handheld Roll + Translation + 2px Crisp Monitor Text + Dark Shadow + Blurry Frame 0 ---- */
    {
        const uint32_t W = 1024u, H = 768u;
        const size_t npix = (size_t)W * H;
        uint16_t *gt = (uint16_t *)malloc(npix * sizeof(uint16_t));
        uint16_t *f5[5] = { 0 };
        uint16_t *out = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(gt && out);
        for (int f = 0; f < 5; f++) { f5[f] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(f5[f]); }

        /* Ground truth (aligned to sharpest frame f=1): dark desk mat + midtone texture + 2px monitor text bars */
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                double s = 140.0 + 30.0 * sin((double)x * 0.02) * cos((double)y * 0.02);
                if (x >= 128u && x < 448u && y >= 480u && y < 704u) s = 92.0; /* dark desk shadow */
                if (x >= 256u && x < 768u && y >= 128u && y < 384u) {
                    s = 90.0; /* dark monitor screen */
                    if ((y % 16u) >= 4u && (y % 16u) < 6u && (x % 24u) < 16u) s = 620.0; /* 2px crisp white text */
                    if ((x % 24u) >= 2u && (x % 24u) < 4u && (y % 16u) >= 4u && (y % 16u) < 12u) s = 620.0;
                }
                gt[(size_t)y * W + x] = (uint16_t)s;
            }
        }
        /* f=0: blurry shutter press (3x3 box blur on same-Bayer phase), f=1: crisp anchor (0,0),
         * f=2..4: handheld translation + 0.02 rad roll (up to ~12px spatially varying shift across frame!) */
        const double tx_f[5] = { 0.0, 0.0,  6.0, -8.0,  4.0 };
        const double ty_f[5] = { 0.0, 0.0, -4.0,  6.0, -8.0 };
        const double ang_f[5] = { 0.0, 0.0, 0.016, -0.020, 0.012 };
        uint32_t rng = 0x51a7c0deu;
        for (int f = 0; f < 5; f++) {
            const double ca = cos(ang_f[f]), sa = sin(ang_f[f]);
            for (uint32_t y = 0u; y < H; y++) {
                for (uint32_t x = 0u; x < W; x++) {
                    double base = 0.0;
                    if (f == 0) {
                        /* Slight handheld motion blur in frame 0 (same Bayer phase +-2,+-4) */
                        double sum = 0.0; int cnt = 0;
                        for (int dy = -2; dy <= 2; dy += 2) {
                            for (int dx = -4; dx <= 4; dx += 2) {
                                int sx = (int)x + dx, sy = (int)y + dy;
                                if (sx < 0) sx = (int)(x & 1u);
                                if (sx >= (int)W) sx = (int)(W - 2u + (x & 1u));
                                if (sy < 0) sy = (int)(y & 1u);
                                if (sy >= (int)H) sy = (int)(H - 2u + (y & 1u));
                                sum += (double)gt[(size_t)sy * W + (size_t)sx];
                                cnt++;
                            }
                        }
                        base = sum / (double)cnt;
                    } else {
                        double cx = (double)x - (double)W * 0.5;
                        double cy = (double)y - (double)H * 0.5;
                        int sx = (int)llround(ca * cx - sa * cy + (double)W * 0.5 + tx_f[f]);
                        int sy = (int)llround(sa * cx + ca * cy + (double)H * 0.5 + ty_f[f]);
                        sx = (sx & ~1) | (int)(x & 1u);
                        sy = (sy & ~1) | (int)(y & 1u);
                        if (sx < 0) sx = (int)(x & 1u);
                        if (sx >= (int)W) sx = (int)(W - 2u + (x & 1u));
                        if (sy < 0) sy = (int)(y & 1u);
                        if (sy >= (int)H) sy = (int)(H - 2u + (y & 1u));
                        base = (double)gt[(size_t)sy * W + (size_t)sx];
                    }
                    int n6 = 0;
                    for (int k = 0; k < 6; k++) {
                        rng = rng * 1664525u + 1013904223u;
                        n6 += (int)((rng >> 24) & 15u) - 8;
                    }
                    /* Realistic OV50E40 ISO 368 dark shadow noise (~4.8 DN) + shot noise */
                    double sig = (double)n6 * 0.45 * (1.0 + sqrt(fmax(base - 64.0, 0.0)) * 0.04);
                    int v = (int)llround(base + sig);
                    if (v < 64) v = 64;
                    if (v > 1023) v = 1023;
                    f5[f][(size_t)y * W + x] = (uint16_t)v;
                }
            }
        }
        uint32_t anc = cam3ad_m3_select_sharpest_anchor(f5, 5u, W, H);
        /* Blurry frame 0 MUST be rejected in favor of one of the sharp frames 1..4 */
        assert(anc >= 1u && anc < 5u);

        cam3ad_stock_opencl_reset_stats();
        cam3ad_m3_raw_quality_t q;
        assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(f5, 5u, W, H, 0, NX_MFNR_MODE_NORMAL, 368,
               64.0f, 1023.0f, 0, out, &q) == 0);
        cam3ad_stock_opencl_stats_t os;
        cam3ad_stock_opencl_get_stats(&os);
        assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);

        /* Compute noiseless ground truth in the exact coordinate frame of selected sharp anchor `anc` */
        const double ca_a = cos(ang_f[anc]), sa_a = sin(ang_f[anc]);
        double sh_sq_anc = 0.0, sh_sq_fus = 0.0; uint64_t sh_n = 0ULL;
        for (uint32_t y = 496u; y < 688u; y++) {
            for (uint32_t x = 144u; x < 432u; x++) {
                double cx = (double)x - (double)W * 0.5;
                double cy = (double)y - (double)H * 0.5;
                int sx = (int)llround(ca_a * cx - sa_a * cy + (double)W * 0.5 + tx_f[anc]);
                int sy = (int)llround(sa_a * cx + ca_a * cy + (double)H * 0.5 + ty_f[anc]);
                sx = (sx & ~1) | (int)(x & 1u);
                sy = (sy & ~1) | (int)(y & 1u);
                if (sx < 0) sx = (int)(x & 1u);
                if (sx >= (int)W) sx = (int)(W - 2u + (x & 1u));
                if (sy < 0) sy = (int)(y & 1u);
                if (sy >= (int)H) sy = (int)(H - 2u + (y & 1u));
                double gtv = (double)gt[(size_t)sy * W + (size_t)sx];
                size_t idx = (size_t)y * W + x;
                double da = (double)f5[anc][idx] - gtv;
                double df = (double)out[idx]     - gtv;
                sh_sq_anc += da * da; sh_sq_fus += df * df; sh_n++;
            }
        }
        double sh_rmse_anc = sqrt(sh_sq_anc / (double)sh_n);
        double sh_rmse_fus = sqrt(sh_sq_fus / (double)sh_n);

        double txt_mae_anc = 0.0, txt_mae_fus = 0.0; uint64_t txt_n = 0ULL;
        for (uint32_t y = 144u; y < 368u; y++) {
            for (uint32_t x = 272u; x < 752u; x++) {
                double cx = (double)x - (double)W * 0.5;
                double cy = (double)y - (double)H * 0.5;
                int sx = (int)llround(ca_a * cx - sa_a * cy + (double)W * 0.5 + tx_f[anc]);
                int sy = (int)llround(sa_a * cx + ca_a * cy + (double)H * 0.5 + ty_f[anc]);
                sx = (sx & ~1) | (int)(x & 1u);
                sy = (sy & ~1) | (int)(y & 1u);
                if (sx < 0) sx = (int)(x & 1u);
                if (sx >= (int)W) sx = (int)(W - 2u + (x & 1u));
                if (sy < 0) sy = (int)(y & 1u);
                if (sy >= (int)H) sy = (int)(H - 2u + (y & 1u));
                double gtv = (double)gt[(size_t)sy * W + (size_t)sx];
                size_t idx = (size_t)y * W + x;
                txt_mae_anc += fabs((double)f5[anc][idx] - gtv);
                txt_mae_fus += fabs((double)out[idx]     - gtv);
                txt_n++;
            }
        }
        txt_mae_anc /= (double)txt_n;
        txt_mae_fus /= (double)txt_n;

        printf("GATE3D_ROLL_TEXT_SHADOW_PASS anc=%u snr_gain=+%.2fdB mean_w=%.3f ghost=%.2f%% "
               "shadow_rmse=%.2f->%.2f text_mae=%.2f->%.2f\n",
               anc, q.snr_gain_db, q.mean_fusion_weight, q.ghost_rejected_pct,
               sh_rmse_anc, sh_rmse_fus, txt_mae_anc, txt_mae_fus);
        fflush(stdout);
        assert(q.snr_gain_db >= 4.0f);
        assert(q.ghost_rejected_pct < 40.0f && q.mean_fusion_weight > 0.60f);
        assert(sh_rmse_fus <= sh_rmse_anc * 0.60);
        assert(txt_mae_fus <= txt_mae_anc * 1.02);
        free(gt); free(out);
        for (int f = 0; f < 5; f++) free(f5[f]);
    }

    /* ---- Gate 4A: Real OV50E40 12MP (4096x3072) 4N+2S Bright DeghostHDR (if nsh_f0..f3 present) ---- */
    if (real_dir != NULL && real_dir[0] != '\0') {
        const uint32_t W = 4096u, H = 3072u;
        uint16_t *n4[4] = { 0 };
        int ok_cnt = 0;
        for (int i = 0; i < 4; i++) {
            char p[512];
            snprintf(p, sizeof(p), "%s/nsh_f%d_raw10.bin", real_dir, i);
            n4[i] = load_raw10_file_u16(p, W, H);
            if (n4[i] != NULL) ok_cnt++;
        }
        if (ok_cnt == 4) {
            const size_t npix = (size_t)W * H;
            uint16_t *s2[2] = { (uint16_t *)malloc(npix * sizeof(uint16_t)),
                                (uint16_t *)malloc(npix * sizeof(uint16_t)) };
            uint16_t *out = (uint16_t *)malloc(npix * sizeof(uint16_t));
            assert(s2[0] && s2[1] && out);
            /* Synthesize physical -2EV (hdr_gain=4x) short brackets from real OV50E40 12MP burst
             * + realistic backlit window [2600..3600)x[200..1000) clipped in normal, textured in short,
             * + moving ghost patch in short0 [2700..2900)x[300..500) to exercise Stock DeghostHDR! */
            for (uint32_t y = 0u; y < H; y++) {
                for (uint32_t x = 0u; x < W; x++) {
                    size_t idx = (size_t)y * W + x;
                    int lin = (int)n4[0][idx] - 64;
                    if (lin < 0) lin = 0;
                    int sv = 64 + lin / 4;
                    if (x >= 2600u && x < 3600u && y >= 200u && y < 1000u) {
                        for (int f = 0; f < 4; f++) n4[f][idx] = 1023u;
                        /* Crisp window-blind pattern visible only in -2EV short exposure */
                        sv = 480 + ((((x >> 4) + (y >> 4)) & 1u) ? 180 : -90);
                    }
                    s2[0][idx] = (uint16_t)sv;
                    s2[1][idx] = (uint16_t)sv;
                    if (x >= 2700u && x < 2900u && y >= 300u && y < 500u) {
                        s2[0][idx] = 110u; /* moving dark ghost in short0 only! */
                    }
                }
            }
            cam3ad_stock_opencl_reset_stats();
            cam3ad_m3_raw_quality_t q;
            assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n4, 4u, s2, 2u, W, H, 0, 800, 200,
                   64.0f, 1023.0f, 0, wb4_d65, 4.0f, 2.2f, false, out, &q) == 0);
            cam3ad_stock_opencl_stats_t os;
            cam3ad_stock_opencl_get_stats(&os);
            printf("GATE4A_REAL_OV50E40_12MP_4N2S_DGHDR_PASS hl_rec=%.1f%%(clip=%.2f%%->%.2f%%) "
                   "ghost=%.2f%% snr=+%.2fdB svm_peak=%uKB ocl=%u\n",
                   q.hl_recovered_pct, q.hl_clipped_before_pct, q.hl_clipped_after_pct,
                   q.ghost_rejected_pct, q.snr_gain_db, q.ocl_svm_peak_kb, q.ocl_dispatches);
            fflush(stdout);
            assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);
            assert(q.hl_recovered_pct >= 85.0f);
            assert(q.ghost_rejected_pct > 0.0f);
            assert(q.ocl_svm_peak_kb < 150u * 1024u);
            free(s2[0]); free(s2[1]); free(out);
        }
        for (int i = 0; i < 4; i++) free(n4[i]);
    }

    /* ---- Gate 4B: Golden Night DeghostHDR (4N+2S, hdr_gain=8.0x, Neon Sign + Dark Street + Moving Ghost) ---- */
    {
        const uint32_t W = 1024u, H = 768u;
        const size_t npix = (size_t)W * H;
        uint16_t *n4[4] = { 0 }, *s2[2] = { 0 };
        uint16_t *out = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(out != NULL);
        for (int i = 0; i < 4; i++) { n4[i] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(n4[i]); }
        for (int i = 0; i < 2; i++) { s2[i] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(s2[i]); }

        uint32_t rng = 0xABCD9876u;
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                size_t idx = (size_t)y * W + x;
                double true_lin = 120.0 + 40.0 * sin((double)x * 0.02) * cos((double)y * 0.02);
                if (x >= 560u && x < 920u && y >= 80u && y < 380u) {
                    /* Bright neon sign: 4500..6500 linear DN (totally clipped at 1023 in normal exposure) */
                    true_lin = 4800.0 + ((((x >> 4) ^ (y >> 4)) & 1u) ? 1400.0 : -800.0);
                }
                for (int f = 0; f < 4; f++) {
                    rng = rng * 1664525u + 1013904223u;
                    int n = (int)((rng >> 24) & 31u) - 16;
                    int v = 64 + (int)llround(true_lin) + n;
                    if (v < 64) v = 64;
                    if (v > 1023) v = 1023;
                    n4[f][idx] = (uint16_t)v;
                }
                for (int s = 0; s < 2; s++) {
                    rng = rng * 1664525u + 1013904223u;
                    int n = (int)((rng >> 26) & 7u) - 4;
                    int v = 64 + (int)llround(true_lin / 8.0) + n;
                    if (s == 0 && x >= 640u && x < 760u && y >= 160u && y < 280u) {
                        v = 90; /* ghost in short0 recovered from short1 */
                    }
                    if (v < 64) v = 64;
                    if (v > 1023) v = 1023;
                    s2[s][idx] = (uint16_t)v;
                }
            }
        }

        cam3ad_stock_opencl_reset_stats();
        cam3ad_m3_raw_quality_t q;
        assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n4, 4u, s2, 2u, W, H, 0, 3200, 400,
               64.0f, 1023.0f, 0, wb4_d65, 8.0f, 2.8f, true, out, &q) == 0);
        cam3ad_stock_opencl_stats_t os;
        cam3ad_stock_opencl_get_stats(&os);
        assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);

        /* Verify recovered neon sign contrast (was 0 std when clipped at 1023, now > 25 DN crisp contrast!) */
        double hl_s = 0.0, hl_s2 = 0.0;
        uint64_t hl_n = 0ULL;
        for (uint32_t y = 120u; y < 340u; y++) {
            for (uint32_t x = 600u; x < 880u; x++) {
                double v = (double)out[(size_t)y * W + x];
                hl_s += v; hl_s2 += v * v; hl_n++;
            }
        }
        double hl_mean = hl_s / (double)hl_n;
        double hl_std = sqrt(fmax(0.0, hl_s2 / (double)hl_n - hl_mean * hl_mean));
        printf("GATE4B_NIGHT_HDR_8X_PASS hl_rec=%.1f%% hl_contrast_std=%.2f(mean=%.1f) ghost=%.2f%% snr=+%.2fdB ocl=%u\n",
               q.hl_recovered_pct, hl_std, hl_mean, q.ghost_rejected_pct, q.snr_gain_db, q.ocl_dispatches);
        fflush(stdout);
        assert(q.hl_recovered_pct >= 85.0f);
        assert(q.ghost_rejected_pct > 0.0f);
        assert(hl_std >= 15.0);
        assert(q.snr_gain_db >= 2.0f);
        free(out);
        for (int i = 0; i < 4; i++) free(n4[i]);
        for (int i = 0; i < 2; i++) free(s2[i]);
    }

    /* ---- Gate 4C: DeghostHDR ADRC=3.0 Exposure Alignment + Strict Monotonicity + Shadow WB Invariance ----
     * Reproduces v58-wave3 IMG_0282.HEIC (clip=0%, green=47 above BL=64, ADRC=3.00, hdr_gain=4.0,
     * WB={2.375,1.0,1.0,1.735}) and verifies:
     *   1) Strictly monotonic tone curve across G_in = 5..950 (zero Mertens solarization dip),
     *   2) Midtone G_in=47 lifts to [80..108] (+1.1..+1.3 EV vs old 38.1 crush, matching Android W4!),
     *   3) Exact 2x2 quad WB invariance & signed dark-noise symmetry (zero blue/violet shadow cast),
     *   4) Post-ADRC Stage 3 M4 handoff uses true fused_noise_std so M4 ANR142 stays clean. */
    {
        const uint32_t W = 512u, H = 512u;
        const size_t npix = (size_t)W * H;
        uint16_t *n3[3] = { 0 }, *s2[2] = { 0 };
        uint16_t *out_a3 = (uint16_t *)malloc(npix * sizeof(uint16_t));
        uint16_t *out_a1 = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(out_a3 && out_a1);
        for (int i = 0; i < 3; i++) { n3[i] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(n3[i]); }
        for (int i = 0; i < 2; i++) { s2[i] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(s2[i]); }

        const float wb_desk[4] = { 2.375f, 1.0f, 1.0f, 1.735f };
        uint32_t rng = 0x58C0FFEEu;
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                float g_lin;
                if (y < 128u) {
                    /* Noisy dark desk mat (G_in = 10 above BL=64) to test sub-black shadow neutrality */
                    g_lin = 10.0f;
                } else if (y < 256u) {
                    /* Exact IMG_0282.HEIC midtone (G_in = 47 above BL=64) */
                    g_lin = 47.0f;
                } else {
                    /* Full horizontal monotonicity ramp G_in = 5..950 (clip=0%) */
                    g_lin = 5.0f + 945.0f * ((float)(x & ~1u) / (float)(W - 2u));
                }
                int c = (int)(((y & 1u) << 1) | (x & 1u));
                float ch_lin = g_lin / wb_desk[c];
                for (int f = 0; f < 3; f++) {
                    float noise = 0.0f;
                    if (y < 128u) {
                        /* Symmetric zero-mean read noise +/-5 DN around BL+ch_lin */
                        rng = rng * 1664525u + 1013904223u;
                        int u1 = (int)((rng >> 24) & 7u);
                        rng = rng * 1664525u + 1013904223u;
                        int u2 = (int)((rng >> 24) & 7u);
                        noise = (float)(u1 - u2);
                    }
                    int v = (int)llround(64.0 + (double)ch_lin + (double)noise);
                    if (v < 0) v = 0;
                    if (v > 1023) v = 1023;
                    n3[f][(size_t)y * W + x] = (uint16_t)v;
                }
                for (int s = 0; s < 2; s++) {
                    int vs = (int)llround(64.0 + (double)ch_lin * 0.25);
                    if (vs < 0) vs = 0;
                    if (vs > 1023) vs = 1023;
                    s2[s][(size_t)y * W + x] = (uint16_t)vs;
                }
            }
        }

        cam3ad_stock_opencl_reset_stats();
        cam3ad_m3_raw_quality_t q3, q1;
        assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n3, 3u, s2, 2u, W, H, 0, 1000, 250,
               64.0f, 1023.0f, 0, wb_desk, 4.0f, 3.00f, false, out_a3, &q3) == 0);
        assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n3, 3u, s2, 2u, W, H, 0, 1000, 250,
               64.0f, 1023.0f, 0, wb_desk, 4.0f, 1.00f, false, out_a1, &q1) == 0);
        cam3ad_stock_opencl_stats_t os;
        cam3ad_stock_opencl_get_stats(&os);
        assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);

        /* 1. Strict monotonicity on horizontal ramp y=384 (G_in = 5..950) */
        double prev_g = -1.0;
        for (uint32_t x = 16u; x < W - 16u; x += 8u) {
            uint32_t x0 = x & ~1u;
            double g = 0.5 * ((double)out_a3[384u * W + x0 + 1u] + (double)out_a3[385u * W + x0]) - 64.0;
            assert(g >= prev_g - 1.5); /* allow <=1.5 DN rounding/local-mod tolerance */
            prev_g = g;
        }
        /* 2. Midtone lift (y=192, G_in=47): ADRC=3.0 must lift into [80..108] and clearly beat ADRC=1.0 */
        double mid_r3 = 0.0, mid_g3 = 0.0, mid_b3 = 0.0, mid_g1 = 0.0;
        uint64_t mid_n = 0ULL;
        for (uint32_t y = 160u; y < 224u; y += 2u) {
            for (uint32_t x = 64u; x < W - 64u; x += 2u) {
                mid_r3 += (double)out_a3[(size_t)y * W + x] - 64.0;
                mid_g3 += 0.5 * ((double)out_a3[(size_t)y * W + x + 1u] + (double)out_a3[(size_t)(y + 1u) * W + x]) - 64.0;
                mid_b3 += (double)out_a3[(size_t)(y + 1u) * W + x + 1u] - 64.0;
                mid_g1 += 0.5 * ((double)out_a1[(size_t)y * W + x + 1u] + (double)out_a1[(size_t)(y + 1u) * W + x]) - 64.0;
                mid_n++;
            }
        }
        mid_r3 /= (double)mid_n; mid_g3 /= (double)mid_n; mid_b3 /= (double)mid_n; mid_g1 /= (double)mid_n;
        double mid_wb_rg = (mid_r3 * 2.375) / fmax(mid_g3, 1.0);
        double mid_wb_bg = (mid_b3 * 1.735) / fmax(mid_g3, 1.0);

        /* 3. Noisy dark shadow WB invariance (y=32..96, G_in=10 with symmetric read noise around BL=64):
         * compare output WB ratios directly against the actual 10-bit quantized input WB ratios so
         * test-input integer rounding (llround(4.21)=4, llround(5.76)=6) never masks or fakes ISP drift. */
        double in_r = 0.0, in_g = 0.0, in_b = 0.0;
        double sh_r = 0.0, sh_g = 0.0, sh_b = 0.0;
        uint64_t sh_n = 0ULL;
        for (uint32_t y = 32u; y < 96u; y += 2u) {
            for (uint32_t x = 64u; x < W - 64u; x += 2u) {
                for (int f = 0; f < 3; f++) {
                    in_r += ((double)n3[f][(size_t)y * W + x] - 64.0) / 3.0;
                    in_g += (0.5 * ((double)n3[f][(size_t)y * W + x + 1u] + (double)n3[f][(size_t)(y + 1u) * W + x]) - 64.0) / 3.0;
                    in_b += ((double)n3[f][(size_t)(y + 1u) * W + x + 1u] - 64.0) / 3.0;
                }
                sh_r += (double)out_a3[(size_t)y * W + x] - 64.0;
                sh_g += 0.5 * ((double)out_a3[(size_t)y * W + x + 1u] + (double)out_a3[(size_t)(y + 1u) * W + x]) - 64.0;
                sh_b += (double)out_a3[(size_t)(y + 1u) * W + x + 1u] - 64.0;
                sh_n++;
            }
        }
        in_r /= (double)sh_n; in_g /= (double)sh_n; in_b /= (double)sh_n;
        sh_r /= (double)sh_n; sh_g /= (double)sh_n; sh_b /= (double)sh_n;
        double in_wb_rg = (in_r * 2.375) / fmax(in_g, 1.0);
        double in_wb_bg = (in_b * 1.735) / fmax(in_g, 1.0);
        double sh_wb_rg = (sh_r * 2.375) / fmax(sh_g, 1.0);
        double sh_wb_bg = (sh_b * 1.735) / fmax(sh_g, 1.0);

        /* 4. Post-ADRC Stage 3 M4 handoff keeps true fused_noise_std -> protects M4 ANR strength */
        cam3ad_m3_m4_handoff_t hh3;
        cam3ad_m3_compute_m4_handoff(CAM3AD_M3_ROUTE_STAGE3_DGHDR, 3u, 2u, 2.66f, 1.0f, 3.00f, 4.0f, &hh3);
        cam3ad_m3_raw_quality_t q_lifted;
        memset(&q_lifted, 0, sizeof(q_lifted));
        q_lifted.anchor_noise_std = 4.0f;
        q_lifted.fused_noise_std  = 4.5f; /* post-ADRC pixel std >= anchor even though signal-norm SNR is +4.5 dB */
        q_lifted.snr_gain_db      = 4.5f;
        q_lifted.mean_fusion_weight = 0.90f;
        cam3ad_m3_refine_handoff_from_quality(&hh3, CAM3AD_M3_ROUTE_STAGE3_DGHDR, 3u, 2.66f, &q_lifted);
        assert(fabsf(hh3.eff_sensor_gain - 2.66f) < 0.01f); /* s_div=1.0 -> M4 keeps full 2.66x ANR! */
        assert(fabsf(hh3.eff_drc_gain - 1.075f) < 0.01f); /* Wave 38: <=1.15f prevents double-LTM washout */

        printf("GATE4C_DGHDR_ADRC_EXPOSURE_MONO_WB_PASS mid_g(a1=%.1f->a3=%.1f) mid_wb=(%.3f,%.3f) "
               "sh_g=%.1f sh_wb=(%.3f->%.3f,%.3f->%.3f) clip_after=%.2f%%\n",
               mid_g1, mid_g3, mid_wb_rg, mid_wb_bg, sh_g,
               in_wb_rg, sh_wb_rg, in_wb_bg, sh_wb_bg, q3.hl_clipped_after_pct);
        fflush(stdout);
        assert(mid_g3 >= 80.0 && mid_g3 <= 108.0);
        assert(mid_g3 >= mid_g1 * 1.65);
        assert(fabs(mid_wb_rg - 1.0) < 0.03 && fabs(mid_wb_bg - 1.0) < 0.03);
        assert(fabs(sh_wb_rg - in_wb_rg) < 0.035 && fabs(sh_wb_bg - in_wb_bg) < 0.035);
        assert(q3.hl_clipped_after_pct < 0.01f);

        free(out_a3); free(out_a1);
        for (int i = 0; i < 3; i++) free(n3[i]);
        for (int i = 0; i < 2; i++) free(s2[i]);
    }

    /* ---- Gate 4D (Wave 6): Parallel RAW10 12MP Bit-Exactness + Night ISO3200 Shadow Guard +
     * Night HDR 1.25x Brighten Floor + 2x ISZ Step 7 M4 Gain Parity ---- */
    {
        /* 1. Full 12MP (4096x3072) 4-way parallel MIPI RAW10 pack <-> unpack bit-exact round-trip */
        const uint32_t W12 = 4096u, H12 = 3072u, S12 = (W12 * 5u) / 4u;
        uint16_t *raw_src = (uint16_t *)malloc((size_t)W12 * H12 * sizeof(uint16_t));
        uint16_t *raw_rt  = (uint16_t *)malloc((size_t)W12 * H12 * sizeof(uint16_t));
        uint8_t  *packed  = (uint8_t *)malloc((size_t)S12 * H12);
        assert(raw_src && raw_rt && packed);
        for (uint32_t y = 0u; y < H12; y++) {
            uint16_t *row = raw_src + (size_t)y * W12;
            for (uint32_t x = 0u; x < W12; x++) {
                row[x] = (uint16_t)((x * 37u + y * 131u + (x >> 2)) & 0x3ffu);
            }
        }
        assert(cam3ad_m3_pack_mipi_raw10(raw_src, W12, H12, S12, packed) == 0);
        assert(cam3ad_m3_unpack_mipi_raw10(packed, W12, H12, S12, raw_rt) == 0);
        assert(memcmp(raw_src, raw_rt, (size_t)W12 * H12 * sizeof(uint16_t)) == 0);
        free(raw_src); free(raw_rt); free(packed);

        /* 2. Night ISO=3200 dark-shadow (G_in=14 above BL=64, sigma=16) 8F MFNR speckle suppression
         *    + Night HDR adrc=1.0 anti-crush brighten floor (>= 1.20x vs Day adrc=1.0) */
        const uint32_t W = 512u, H = 512u;
        const size_t npix = (size_t)W * H;
        uint16_t *n8[8] = { 0 }, *s2[2] = { 0 };
        uint16_t *out_mfnr = (uint16_t *)malloc(npix * sizeof(uint16_t));
        uint16_t *out_nhdr = (uint16_t *)malloc(npix * sizeof(uint16_t));
        uint16_t *out_dhdr = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(out_mfnr && out_nhdr && out_dhdr);
        for (int i = 0; i < 8; i++) { n8[i] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(n8[i]); }
        for (int i = 0; i < 2; i++) { s2[i] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(s2[i]); }

        const float wb_night[4] = { 2.35f, 1.0f, 1.0f, 1.75f };
        uint32_t rng = 0x600D1234u;
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                const float g_lin = (y < 256u) ? 14.0f : 90.0f;
                const int c = (int)(((y & 1u) << 1) | (x & 1u));
                const float base = 64.0f + g_lin / wb_night[c];
                for (int f = 0; f < 8; f++) {
                    /* High-ISO Gaussian-like dark read noise (sigma ~ 18 DN) + rare isolated shot spikes */
                    int ns = 0;
                    for (int k = 0; k < 4; k++) {
                        rng = rng * 1664525u + 1013904223u;
                        ns += (int)((rng >> 24) & 31u) - 16;
                    }
                    double spike = 0.0;
                    if (y < 256u && ((rng >> 16) & 255u) < 4u) {
                        spike = 52.0; /* isolated +3-sigma dark chroma speckle (~1.5% of pixels) */
                    }
                    int v = (int)llround((double)base + (double)ns * 0.95 + spike);
                    if (v < 0) v = 0;
                    if (v > 1023) v = 1023;
                    n8[f][(size_t)y * W + x] = (uint16_t)v;
                }
                for (int s = 0; s < 2; s++) {
                    int vs = (int)llround(64.0 + (double)(g_lin / wb_night[c]) * 0.25);
                    if (vs < 0) vs = 0;
                    if (vs > 1023) vs = 1023;
                    s2[s][(size_t)y * W + x] = (uint16_t)vs;
                }
            }
        }
        cam3ad_m3_raw_quality_t qm, qnh, qdh;
        assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(n8, 8u, W, H, 0, NX_MFNR_MODE_NIGHT, 3200,
               64.0f, 1023.0f, 0, out_mfnr, &qm) == 0);
        assert(qm.snr_gain_db >= 6.0f);
        /* Count dark-region extreme spikes (> +45 DN above true mean) in anchor vs fused */
        uint64_t spk_in = 0ULL, spk_out = 0ULL;
        for (uint32_t y = 32u; y < 224u; y++) {
            for (uint32_t x = 32u; x < W - 32u; x++) {
                if (n8[0][(size_t)y * W + x] > 120u) spk_in++;
                if (out_mfnr[(size_t)y * W + x] > 120u) spk_out++;
            }
        }
        assert(spk_in > 50u && spk_out * 20ULL <= spk_in);

        /* Night HDR (is_night_hdr=true, adrc=1.0) vs Day HDR (is_night_hdr=false, adrc=1.0) */
        assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n8, 3u, s2, 2u, W, H, 0, 3200, 800,
               64.0f, 1023.0f, 0, wb_night, 4.0f, 1.0f, true, out_nhdr, &qnh) == 0);
        assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n8, 3u, s2, 2u, W, H, 0, 3200, 800,
               64.0f, 1023.0f, 0, wb_night, 4.0f, 1.0f, false, out_dhdr, &qdh) == 0);
        double mg_n = 0.0, mg_d = 0.0;
        uint64_t mn = 0ULL;
        for (uint32_t y = 288u; y < 480u; y += 2u) {
            for (uint32_t x = 32u; x < W - 32u; x += 2u) {
                mg_n += 0.5 * ((double)out_nhdr[(size_t)y * W + x + 1u] + (double)out_nhdr[(size_t)(y + 1u) * W + x]) - 64.0;
                mg_d += 0.5 * ((double)out_dhdr[(size_t)y * W + x + 1u] + (double)out_dhdr[(size_t)(y + 1u) * W + x]) - 64.0;
                mn++;
            }
        }
        mg_n /= (double)mn; mg_d /= (double)mn;
        assert(mg_n >= mg_d * 1.18);

        /* 3. 2x ISZ Step 7 M4 handoff gain parity (1x cam0 vs 2x ISZ cam30 on identical 5F burst) */
        const uint32_t Wi = 256u, Hi = 192u, Si = (Wi * 5u) / 4u, Bi = Si * Hi;
        uint8_t *shm5 = (uint8_t *)malloc((size_t)5u * Bi);
        uint8_t *raw_out = (uint8_t *)malloc(Bi);
        assert(shm5 && raw_out);
        for (uint32_t f = 0u; f < 5u; f++) {
            uint16_t *patch = (uint16_t *)malloc((size_t)Wi * Hi * sizeof(uint16_t));
            assert(patch != NULL);
            for (uint32_t y = 0u; y < Hi; y++) {
                memcpy(patch + (size_t)y * Wi, n8[f] + (size_t)(y + 256u) * W, (size_t)Wi * sizeof(uint16_t));
            }
            assert(cam3ad_m3_pack_mipi_raw10(patch, Wi, Hi, Si, shm5 + (size_t)f * Bi) == 0);
            free(patch);
        }
        cam3ad_m3_mf_req_t rq1x, rq2x;
        memset(&rq1x, 0, sizeof(rq1x));
        rq1x.frame_id = 6001u; rq1x.camera_id = 0u; rq1x.route = (uint32_t)CAM3AD_M3_ROUTE_STAGE2_MFNR;
        rq1x.width = Wi; rq1x.height = Hi; rq1x.stride = Si;
        rq1x.black_level = 64u; rq1x.white_level = 1023u;
        rq1x.num_normal = 5u; rq1x.total_shm_bytes = 5u * Bi;
        rq1x.flags = CAM3AD_M3_MF_F_OCL_KERNEL_ONLY | CAM3AD_M3_MF_F_SKIP_M4_ISP;
        rq1x.wb_r = 2.35f; rq1x.wb_g = 1.0f; rq1x.wb_b = 1.75f; rq1x.adrc_gain = 1.40f;
        for (uint32_t f = 0u; f < 5u; f++) {
            rq1x.slots[f].shm_offset = f * Bi; rq1x.slots[f].byte_length = Bi;
            rq1x.slots[f].sensor_gain = 8.0f; rq1x.slots[f].digital_gain = 1.0f; rq1x.slots[f].iso = 800;
        }
        rq2x = rq1x;
        rq2x.camera_id = 30u;
        rq2x.flags |= CAM3AD_M3_MF_F_ISZ_2X;

        cam3ad_m3_mf_resp_t rs1x, rs2x;
        assert(cam3ad_m3_m4_execute_multiframe(NULL, &rq1x, shm5, 5u * Bi, raw_out, Bi, &rs1x) == 0);
        assert(cam3ad_m3_m4_execute_multiframe(NULL, &rq2x, shm5, 5u * Bi, raw_out, Bi, &rs2x) == 0);
        assert(rs2x.post_m3_eff_gain > rs1x.post_m3_eff_gain * 1.30f);
        assert(rs2x.post_m3_eff_gain <= 8.01f);
        assert(fabsf(rs2x.post_m3_drc_gain - rs1x.post_m3_drc_gain) < 1e-4f);

        cam3ad_stock_opencl_stats_t os;
        cam3ad_stock_opencl_get_stats(&os);
        assert(os.svm_live_bytes == 0u && os.buf_live_bytes == 0u);
        printf("GATE4D_WAVE6_NIGHT_ISZ_PARALLEL_PASS 12mp_rt=BITEXACT night_snr=+%.2fdB spk=%llu->%llu "
               "nhdr_lift=%.2fx isz_gain=%.2f->%.2f\n",
               qm.snr_gain_db, (unsigned long long)spk_in, (unsigned long long)spk_out,
               mg_n / fmax(mg_d, 1.0), rs1x.post_m3_eff_gain, rs2x.post_m3_eff_gain);
        fflush(stdout);

        free(shm5); free(raw_out);
        free(out_mfnr); free(out_nhdr); free(out_dhdr);
        for (int i = 0; i < 8; i++) free(n8[i]);
        for (int i = 0; i < 2; i++) free(s2[i]);
    }

    (void)real_8f_tested; (void)real_8f_snr; (void)real_8f_de00; (void)real_8f_svm_kb; (void)real_8f_ocl;
}

int main(int argc, char **argv)
{
    const char *real_dir = (argc > 1) ? argv[1] : "";
    run_gate2_tests();
    run_gate3_and_gate4(real_dir);
    printf("M3_M4_FUSION_HOST_ALL_GATES_PASS\n");
    return 0;
}
"""


def gate2_3_4_host_asan(repo: pathlib.Path, cc: str, cxx: str, real_raw_dir: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"

    with tempfile.TemporaryDirectory(prefix="m3_m4_fusion_host_") as td:
        tdp = pathlib.Path(td)

        # C++17 ABI check
        cpp_src = tdp / "abi_check.cpp"
        cpp_bin = tdp / "abi_check"
        cpp_src.write_text(CPP_ABI_TEST, encoding="utf-8")
        subprocess.run([
            cxx, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{cam3ad}", f"-I{usr}",
            str(cpp_src), "-o", str(cpp_bin),
        ], check=True)
        out_cpp = subprocess.check_output([str(cpp_bin)], text=True).strip()
        assert "CPP17_ABI_OK" in out_cpp
        print("  [PASS] Gate 2a C++17 -Werror ABI check: all 6 wire structs & opcodes 9/10/11 verified")

        # C11 ASan + LSan + UBSan full harness
        stub_sys = tdp / "stub_inc" / "sys"
        stub_sys.mkdir(parents=True, exist_ok=True)
        (stub_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IOC(inout,group,num,len) (((unsigned long)(inout))|(((unsigned long)(len)&0x1fffu)<<16)|((unsigned long)(group)<<8)|(unsigned long)(num))\n"
            "#define _IO(g,n) _IOC(0x20000000u,(g),(n),0)\n"
            "#define _IOR(g,n,t) _IOC(0x40000000u,(g),(n),sizeof(t))\n"
            "#define _IOW(g,n,t) _IOC(0x80000000u,(g),(n),sizeof(t))\n"
            "#define _IOWR(g,n,t) _IOC(0xc0000000u,(g),(n),sizeof(t))\n"
            "#endif\n",
            encoding="utf-8",
        )
        c_src = tdp / "harness.c"
        c_bin = tdp / "harness"
        c_src.write_text(C_HARNESS_SRC, encoding="utf-8")
        tus = [
            str(c_src),
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
            str(usr / "cam3ad_client.c"),
        ]
        subprocess.run([
            cc, "-std=c11", "-O2", "-g", "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
            f"-I{tdp / 'stub_inc'}", f"-I{sys_inc}", f"-I{cam3ad}", f"-I{usr}",
            *tus, "-lm", "-lz", "-lpthread", "-o", str(c_bin),
        ], check=True, timeout=180)

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        cmd = [str(c_bin)] + ([real_raw_dir] if real_raw_dir else [])
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
        for line in res.stdout.splitlines():
            print("   ", line)
        if res.returncode != 0:
            print("  [HARNESS STDERR]\n" + res.stderr)
            raise RuntimeError(f"ASan harness exited with rc={res.returncode}")
        assert "GATE2_PASS" in res.stdout
        assert "GATE3C_GOLDEN_8F_MFNR_PASS" in res.stdout
        assert "GATE3D_ROLL_TEXT_SHADOW_PASS" in res.stdout
        assert "GATE4B_NIGHT_HDR_8X_PASS" in res.stdout
        assert "GATE4C_DGHDR_ADRC_EXPOSURE_MONO_WB_PASS" in res.stdout
        assert "GATE4D_WAVE6_NIGHT_ISZ_PARALLEL_PASS" in res.stdout
        assert "M3_M4_FUSION_HOST_ALL_GATES_PASS" in res.stdout
        print("  [PASS] Gates 2..4 ASan+LSan+UBSan (0 leaks, 0 UB): Jetsam + Low-Light MFNR + DeghostHDR ALL PASS")


C_EQUIV_HARNESS = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

static void dump_blob(const char *dir, const char *name, const void *ptr, size_t nbytes)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.bin", dir, name);
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    assert(fwrite(ptr, 1u, nbytes, fp) == nbytes);
    fclose(fp);
}

int main(int argc, char **argv)
{
    assert(argc >= 2);
    const char *out_dir = argv[1];
    const char *real_dir = (argc >= 3) ? argv[2] : "";

    /* 1. Unpack & Pack across odd/non-16 and full 12MP widths */
    const uint32_t widths[4] = { 68u, 72u, 256u, 524u };
    for (int wi = 0; wi < 4; wi++) {
        const uint32_t W = widths[wi], H = 64u, S = (W * 5u) / 4u + 16u;
        uint16_t *src = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
        uint8_t  *pk  = (uint8_t *)malloc((size_t)S * H);
        uint16_t *upk = (uint16_t *)malloc((size_t)W * H * sizeof(uint16_t));
        assert(src && pk && upk);
        memset(pk, 0xA5, (size_t)S * H);
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                src[(size_t)y * W + x] = (uint16_t)((x * 53u + y * 97u + (x ^ y)) % 1050u);
            }
        }
        assert(cam3ad_m3_pack_mipi_raw10(src, W, H, S, pk) == 0);
        assert(cam3ad_m3_unpack_mipi_raw10(pk, W, H, S, upk) == 0);
        char nm1[64], nm2[64];
        snprintf(nm1, sizeof(nm1), "pk_%u", W);
        snprintf(nm2, sizeof(nm2), "upk_%u", W);
        dump_blob(out_dir, nm1, pk, (size_t)S * H);
        dump_blob(out_dir, nm2, upk, (size_t)W * H * sizeof(uint16_t));
        free(src); free(pk); free(upk);
    }

    /* 2. Synthetic 512x384 burst with text edges, dark shadows, motion, and highlight clip */
    const uint32_t W = 512u, H = 384u;
    const size_t npix = (size_t)W * H;
    const int w = (int)W, h = (int)H, w2 = w / 2, h2 = h / 2;
    const int w_8 = w >> 3, h_8 = h >> 3;
    const int num_tx = (w >> 4) - 1, num_ty = (h >> 4) - 1;
    const size_t num_tiles = (size_t)num_tx * (size_t)num_ty;

    uint16_t *n8[8], *s2[2];
    for (int f = 0; f < 8; f++) { n8[f] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(n8[f]); }
    for (int s = 0; s < 2; s++) { s2[s] = (uint16_t *)malloc(npix * sizeof(uint16_t)); assert(s2[s]); }

    uint32_t rng = 0x77112233u;
    const float wb[4] = { 2.35f, 1.0f, 1.0f, 1.75f };
    for (uint32_t y = 0u; y < H; y++) {
        for (uint32_t x = 0u; x < W; x++) {
            float base = (y < 128u) ? 76.0f : (y < 256u ? 220.0f : 980.0f);
            if (((x >> 3) & 1u) && y >= 140u && y < 220u) base += 180.0f;
            for (int f = 0; f < 8; f++) {
                rng = rng * 1664525u + 1013904223u;
                int n = (int)((rng >> 24) & 31u) - 16;
                int v = (int)base + n;
                if (f == 3 && x >= 100u && x < 180u && y >= 150u && y < 210u) v += 240; /* moving ghost */
                if (v < 0) v = 0;
                if (v > 1023) v = 1023;
                n8[f][(size_t)y * W + x] = (uint16_t)v;
            }
            for (int s = 0; s < 2; s++) {
                int vs = 64 + (int)((base - 64.0f) * 0.25f);
                if (vs < 0) vs = 0;
                if (vs > 1023) vs = 1023;
                s2[s][(size_t)y * W + x] = (uint16_t)vs;
            }
        }
    }

    /* 3. Individual OpenCL kernels */
    uint16_t *ref_mean = (uint16_t *)calloc((size_t)w_8 * h_8 * 4u, 2u);
    uint16_t *alt_mean = (uint16_t *)calloc(num_tiles * 64u, 2u);
    float    *var_tile = (float *)calloc(num_tiles * 4u, 4u);
    float    *fr_out   = (float *)calloc(num_tiles, 4u);
    int16_t  *align_r  = (int16_t *)calloc(num_tiles * 2u, 2u);
    uint16_t *dpc_out  = (uint16_t *)malloc(npix * 2u);
    uint16_t *mg_out   = (uint16_t *)calloc((size_t)w2 * h2, 2u);
    uint8_t  *mb_in    = (uint8_t *)malloc((size_t)w2 * h2);
    uint8_t  *mb_tmp   = (uint8_t *)malloc((size_t)w2 * h2);
    uint8_t  *mb_out   = (uint8_t *)malloc((size_t)w2 * h2);
    assert(ref_mean && alt_mean && var_tile && fr_out && align_r && dpc_out && mg_out && mb_in && mb_tmp && mb_out);

    for (size_t i = 0u; i < num_tiles; i++) {
        align_r[i * 2u + 0u] = (int16_t)((i % 5u) - 2);
        align_r[i * 2u + 1u] = (int16_t)(((i / 7u) % 5u) - 2);
    }
    for (size_t i = 0u; i < (size_t)w2 * h2; i++) mb_in[i] = (uint8_t)((i * 37u + 11u) & 255u);

    cam3ad_ocl_kernel_cal_mean_down(n8[0], w, h, 64.0f, 1023.0f, ref_mean, (size_t)w_8, (size_t)h_8);
    cam3ad_ocl_kernel_cal_tile_var(ref_mean, 0.001f, 1e-5f, 64.0f, 1023.0f, w, h, num_tx, num_ty, 16, var_tile, (size_t)num_tx, (size_t)num_ty);
    cam3ad_ocl_kernel_cal_alt_mean_down(n8[1], align_r, w, h, num_tx, num_ty, 1, 64.0f, 1023.0f, alt_mean, (size_t)((num_tx + 1) * 2), (size_t)((num_ty + 1) * 2));
    cam3ad_ocl_kernel_temporal_tile_fusion_rate(ref_mean, alt_mean, var_tile, 1, 16, w, h, num_tx, num_ty, 64.0f, 1023.0f, fr_out, (size_t)num_tx, (size_t)num_ty);
    memcpy(dpc_out, n8[0], npix * 2u);
    cam3ad_ocl_kernel_defective_pixel_correction(dpc_out, ref_mean, w, h, 64.0f, 1023.0f, 0.001f, 1e-5f, 0, dpc_out, (size_t)w2, (size_t)h2);
    cam3ad_ocl_kernel_cal_max_gray(n8[0], wb, w2, h2, 64.0f, 1.0f / 959.0f, mg_out, (size_t)w2, (size_t)h2);
    cam3ad_ocl_kernel_mean_blur_5_landscape(mb_in, w2, h2, (w2 - 4 + 11) / 12, mb_tmp, (size_t)((w2 - 4 + 11) / 12), (size_t)h2);
    cam3ad_ocl_kernel_mean_blur_5_portrait(mb_tmp, w2, h2, (w2 + 15) / 16, mb_out, (size_t)((w2 + 15) / 16), (size_t)h2);

    dump_blob(out_dir, "ref_mean", ref_mean, (size_t)w_8 * h_8 * 4u * 2u);
    dump_blob(out_dir, "alt_mean", alt_mean, num_tiles * 64u * 2u);
    dump_blob(out_dir, "fr_out",   fr_out,   num_tiles * 4u);
    dump_blob(out_dir, "dpc_out",  dpc_out,  npix * 2u);
    dump_blob(out_dir, "mg_out",   mg_out,   (size_t)w2 * h2 * 2u);
    dump_blob(out_dir, "mb_out",   mb_out,   (size_t)w2 * h2);

    /* 3b. Standalone Wave 11 HDR pyramid & tone-map ratio kernels (gdown_u16, gdown_f32, mlap_f32, mlap_u16, tm_ratio) */
    {
        const int pw1 = w2 / 2, ph1 = h2 / 2;
        const int pw2 = pw1 / 2, ph2 = ph1 / 2;
        uint16_t *pyr0 = (uint16_t *)malloc((size_t)w2 * h2 * 4u * sizeof(uint16_t));
        float    *pyr1 = (float *)malloc((size_t)pw1 * ph1 * 4u * sizeof(float));
        float    *pyr2 = (float *)malloc((size_t)pw2 * ph2 * 4u * sizeof(float));
        float    *mrg2 = (float *)malloc((size_t)pw2 * ph2 * sizeof(float));
        float    *mrg1 = (float *)malloc((size_t)pw1 * ph1 * sizeof(float));
        float    *mrg0 = (float *)malloc((size_t)w2 * h2 * sizeof(float));
        float    *tmin = (float *)malloc((size_t)w2 * h2 * sizeof(float));
        uint16_t *trat = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(pyr0 && pyr1 && pyr2 && mrg2 && mrg1 && mrg0 && tmin && trat);
        for (size_t i = 0u; i < (size_t)w2 * h2; i++) {
            const uint16_t b = (uint16_t)((i * 97u + 131u) & 0xFFFFu);
            pyr0[i * 4u + 0u] = b;
            pyr0[i * 4u + 1u] = (uint16_t)((b * 3u + 1024u) & 0xFFFFu);
            pyr0[i * 4u + 2u] = (uint16_t)((b * 5u + 4096u) & 0xFFFFu);
            pyr0[i * 4u + 3u] = (uint16_t)((b * 7u + 8192u) & 0xFFFFu);
            tmin[i] = 10.0f + (float)(b & 4095u) * 8.0f;
        }
        cam3ad_ocl_kernel_gauss_down_5(pyr0, w2, h2, pyr1, pw1, ph1);
        cam3ad_ocl_kernel_gauss_down_5_f32(pyr1, pw1, ph1, pyr2, pw2, ph2);
        for (size_t i = 0u; i < (size_t)pw2 * ph2; i++) {
            mrg2[i] = 0.25f * (pyr2[i * 4u] + pyr2[i * 4u + 1u] + pyr2[i * 4u + 2u] + pyr2[i * 4u + 3u]);
        }
        cam3ad_ocl_kernel_merge_laplace(mrg2, pyr2, pyr1, pw2, ph2, pw1, ph1, 1.0f, mrg1, (size_t)pw1, (size_t)ph1);
        cam3ad_ocl_kernel_merge_laplace_u16(mrg1, pyr1, pyr0, pw1, ph1, w2, h2, 1.0f, mrg0, (size_t)w2, (size_t)h2);
        cam3ad_ocl_kernel_tm_ratio(tmin, mrg0, w2, h2, 1.0f, 1.0f, 10.4f, 16.0f, trat, (size_t)w, (size_t)h);

        dump_blob(out_dir, "gdown_u16", pyr1, (size_t)pw1 * ph1 * 4u * sizeof(float));
        dump_blob(out_dir, "gdown_f32", pyr2, (size_t)pw2 * ph2 * 4u * sizeof(float));
        dump_blob(out_dir, "mlap_f32",  mrg1, (size_t)pw1 * ph1 * sizeof(float));
        dump_blob(out_dir, "mlap_u16",  mrg0, (size_t)w2 * h2 * sizeof(float));
        dump_blob(out_dir, "tm_ratio",  trat, npix * sizeof(uint16_t));
        free(pyr0); free(pyr1); free(pyr2); free(mrg2); free(mrg1); free(mrg0); free(tmin); free(trat);
    }

    /* 4. End-to-end 8F Night MFNR & 3N+2S DeghostHDR */
    uint16_t *out_mfnr = (uint16_t *)malloc(npix * 2u);
    uint16_t *out_hdr  = (uint16_t *)malloc(npix * 2u);
    assert(out_mfnr && out_hdr);
    cam3ad_m3_raw_quality_t qm, qh;
    assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(n8, 8u, W, H, 0, NX_MFNR_MODE_NIGHT, 3200, 64.0f, 1023.0f, 0, out_mfnr, &qm) == 0);
    assert(cam3ad_m3_exec_stock_ocl_hdr_raw(n8, 3u, s2, 2u, W, H, 0, 1000, 250, 64.0f, 1023.0f, 0, wb, 4.0f, 2.5f, false, out_hdr, &qh) == 0);
    dump_blob(out_dir, "mfnr_8f", out_mfnr, npix * 2u);
    dump_blob(out_dir, "hdr_3n2s", out_hdr, npix * 2u);

    /* 5. Real 12MP OV50E40 8F MFNR bit-exact parity (when --real-raw-dir provided) */
    if (real_dir[0] != '\0') {
        char p0[512];
        snprintf(p0, sizeof(p0), "%s/r0_mfnr_f0_raw10.bin", real_dir);
        FILE *tf = fopen(p0, "rb");
        if (tf != NULL) {
            fclose(tf);
            const uint32_t RW = 4096u, RH = 3072u, RS = 5120u;
            const size_t rnpix = (size_t)RW * RH;
            uint8_t *rbuf = (uint8_t *)malloc((size_t)RS * RH);
            uint16_t *rf[8], *rout = (uint16_t *)malloc(rnpix * 2u);
            assert(rbuf && rout);
            for (int f = 0; f < 8; f++) {
                char pf[512];
                snprintf(pf, sizeof(pf), "%s/r0_mfnr_f%d_raw10.bin", real_dir, f);
                FILE *fp = fopen(pf, "rb");
                assert(fp != NULL);
                assert(fread(rbuf, 1u, (size_t)RS * RH, fp) == (size_t)RS * RH);
                fclose(fp);
                rf[f] = (uint16_t *)malloc(rnpix * 2u);
                assert(rf[f] != NULL);
                assert(cam3ad_m3_unpack_mipi_raw10(rbuf, RW, RH, RS, rf[f]) == 0);
            }
            cam3ad_m3_raw_quality_t qr;
            assert(cam3ad_m3_exec_stock_ocl_mfnr_raw(rf, 8u, RW, RH, 0, NX_MFNR_MODE_NIGHT, 3200, 64.0f, 1023.0f, 0, rout, &qr) == 0);
            dump_blob(out_dir, "real12mp_8f", rout, rnpix * 2u);
            for (int f = 0; f < 8; f++) free(rf[f]);
            free(rbuf); free(rout);
        }
    }

    free(out_mfnr); free(out_hdr);
    free(ref_mean); free(alt_mean); free(var_tile); free(fr_out); free(align_r);
    free(dpc_out); free(mg_out); free(mb_in); free(mb_tmp); free(mb_out);
    for (int f = 0; f < 8; f++) free(n8[f]);
    for (int s = 0; s < 2; s++) free(s2[s]);
    return 0;
}
"""


def gate4e_scalar_vs_vector_bitexact(repo: pathlib.Path, cc: str, real_raw_dir: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"

    with tempfile.TemporaryDirectory(prefix="m3_equiv_") as td:
        tdp = pathlib.Path(td)
        src = tdp / "equiv.c"
        src.write_text(C_EQUIV_HARNESS, encoding="utf-8")
        tus = [
            str(src),
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
        ]
        bin_fast = tdp / "equiv_fast"
        bin_scal = tdp / "equiv_scalar"
        common = [
            cc, "-std=c11", "-O2", "-g", "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{cam3ad}", f"-I{usr}",
        ]
        subprocess.run(common + [*tus, "-lm", "-lz", "-lpthread", "-o", str(bin_fast)], check=True, timeout=180)
        subprocess.run(common + ["-DCAM3AD_FORCE_SCALAR", *tus, "-lm", "-lz", "-lpthread", "-o", str(bin_scal)], check=True, timeout=180)

        d_fast = tdp / "out_fast"
        d_scal = tdp / "out_scal"
        d_fast.mkdir()
        d_scal.mkdir()
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        extra = [real_raw_dir] if real_raw_dir else []
        subprocess.run([str(bin_fast), str(d_fast)] + extra, env=env, check=True, timeout=180)
        subprocess.run([str(bin_scal), str(d_scal)] + extra, env=env, check=True, timeout=180)

        blobs = sorted(p.name for p in d_scal.glob("*.bin"))
        assert len(blobs) >= 21, f"Expected >=21 equiv blobs, got {len(blobs)}"
        total_bytes = 0
        for name in blobs:
            b_f = (d_fast / name).read_bytes()
            b_s = (d_scal / name).read_bytes()
            assert b_f == b_s, f"BIT-EXACT MISMATCH between fast/vector and scalar in {name}!"
            total_bytes += len(b_f)
        print(f"  [PASS] Gate 4E Scalar-vs-Vector Bit-Exact Equivalence (ASan+LSan+UBSan): "
              f"{len(blobs)}/{len(blobs)} blobs 0-LSB BIT-EXACT ({total_bytes:,} bytes matched)")


GATE4F_HARNESS_C = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

typedef struct {
    int *arr;
    int  add_val;
    int  tid_seen[8];
} pool_test_ctx_t;

static void
pool_test_worker(int b, int e, int tid, void *vctx)
{
    pool_test_ctx_t *c = (pool_test_ctx_t *)vctx;
    if (tid >= 0 && tid < 8) {
        __atomic_add_fetch(&c->tid_seen[tid], 1, __ATOMIC_RELAXED);
    }
    for (int i = b; i < e; i++) {
        c->arr[i] += c->add_val;
    }
}

typedef void *(*svm_alloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void  (*svm_free_fn)(void *, void *);

int main(int argc, char **argv)
{
    const char *out_dir = (argc > 1) ? argv[1] : ".";
    char p_off[512], p_live[512], p_ping[512];
    snprintf(p_off,  sizeof(p_off),  "%s/diag_offline.json", out_dir);
    snprintf(p_live, sizeof(p_live), "%s/diag_live.json",    out_dir);
    snprintf(p_ping, sizeof(p_ping), "%s/ping_line.txt",     out_dir);

    /* T1: Job-scoped worker pool lifecycle + refcount + zero resident threads */
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    const int max_w = cam3ad_ocl_get_max_workers();
    assert(max_w >= 1 && max_w <= 8);

    cam3ad_ocl_job_scope_begin();
    cam3ad_ocl_job_scope_begin();
    const uint32_t expected_helpers = (max_w >= 2) ? (uint32_t)(max_w - 1) : 0u;
    assert(cam3ad_ocl_job_pool_active_workers() == expected_helpers);

    enum { N_ELEMS = 4096 };
    int *arr = (int *)calloc(N_ELEMS, sizeof(int));
    assert(arr != NULL);
    pool_test_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.arr = arr;
    for (int iter = 1; iter <= 16; iter++) {
        pctx.add_val = iter;
        cam3ad_ocl_parallel_for_tid(N_ELEMS, 64, pool_test_worker, &pctx);
    }
    for (int i = 0; i < N_ELEMS; i++) {
        assert(arr[i] == (16 * 17) / 2);
    }
    free(arr);

    /* Inner scope end keeps workers alive; outer scope end joins ALL workers immediately */
    cam3ad_ocl_job_scope_end();
    assert(cam3ad_ocl_job_pool_active_workers() == expected_helpers);
    cam3ad_ocl_job_scope_end();
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    /* Defensive extra end must be a safe no-op */
    cam3ad_ocl_job_scope_end();
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);

    /* T2: Job-scoped SVM slab reuse + Jetsam hard-cap eviction + 0-leak teardown */
    svm_alloc_fn salloc = (svm_alloc_fn)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
    svm_free_fn  sfree  = (svm_free_fn)cam3ad_stock_opencl_lookup_sym("clSVMFree");
    assert(salloc != NULL && sfree != NULL);

    cam3ad_stock_opencl_reset_stats();
    cam3ad_stock_opencl_set_mem_limit(8u * 1024u * 1024u);
    cam3ad_ocl_job_scope_begin();

    void *p1 = salloc(NULL, 0u, 4u * 1024u * 1024u, 64u);
    assert(p1 != NULL);
    memset(p1, 0x5A, 4096u);
    sfree(NULL, p1);
    cam3ad_stock_opencl_stats_t st;
    cam3ad_stock_opencl_get_stats(&st);
    assert(st.svm_live_bytes == 0ULL);
    assert(cam3ad_ocl_svm_cache_bytes() == 4ULL * 1024ULL * 1024ULL);

    /* Same-size alloc must recycle p1 directly with 0 page-fault churn */
    void *p2 = salloc(NULL, 0u, 4u * 1024u * 1024u, 64u);
    assert(p2 == p1);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    sfree(NULL, p2);
    assert(cam3ad_ocl_svm_cache_bytes() == 4ULL * 1024ULL * 1024ULL);

    /* 6 MiB alloc under 8 MiB hard limit MUST evict cached 4 MiB slab instead of false OOM */
    void *p3 = salloc(NULL, 0u, 6u * 1024u * 1024u, 64u);
    assert(p3 != NULL);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    sfree(NULL, p3);
    assert(cam3ad_ocl_svm_cache_bytes() == 6ULL * 1024ULL * 1024ULL);

    /* Exiting job scope MUST immediately free all cached slabs & join all workers */
    cam3ad_ocl_job_scope_end();
    cam3ad_stock_opencl_get_stats(&st);
    assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);

    /* T3: Error-path teardown under tight OOM cap leaves 0 workers & 0 cached bytes */
    cam3ad_stock_opencl_set_mem_limit(4096u);
    uint16_t *f0 = (uint16_t *)calloc(256u * 256u, sizeof(uint16_t));
    uint16_t *f1 = (uint16_t *)calloc(256u * 256u, sizeof(uint16_t));
    uint16_t *fo = (uint16_t *)calloc(256u * 256u, sizeof(uint16_t));
    assert(f0 && f1 && fo);
    uint16_t *nf[2] = { f0, f1 };
    uint16_t *sf[1] = { f1 };
    const float wb[4] = { 1.8f, 1.0f, 1.0f, 1.6f };
    int rc_m = cam3ad_m3_exec_stock_ocl_mfnr_raw(nf, 2u, 256u, 256u, 0, NX_MFNR_MODE_NIGHT,
                                                 1600, 64.0f, 1023.0f, 0, fo, NULL);
    assert(rc_m < 0);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    int rc_h = cam3ad_m3_exec_stock_ocl_hdr_raw(nf, 1u, sf, 1u, 256u, 256u, 0, 800, 200,
                                                64.0f, 1023.0f, 0, wb, 4.0f, 1.5f, false, fo, NULL);
    assert(rc_h < 0);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    cam3ad_stock_opencl_get_stats(&st);
    assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);
    cam3ad_stock_opencl_set_mem_limit(0u);
    free(f0); free(f1); free(fo);

    /* T4: Readonly --diag-json (offline w/ escaping + live daemon) & --ping line formatting */
    char jbuf[4096];
    cam3ad_m3_diag_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.lib_dir = "/private/var/hakios/cam3a\"test\\dir";
    snap.ipc_sock = "/private/var/tmp/cam3ad.sock";
    snap.stock_libs_present = 6u;
    snap.stock_libs_checked = 6u;
    snap.m3_ready = true;
    snap.m4_ready = true;
    snap.daemon_status = -1;
    assert(cam3ad_m3_format_diag_json(&snap, jbuf, sizeof(jbuf)) > 0);
    FILE *fp = fopen(p_off, "wb");
    assert(fp != NULL);
    fputs(jbuf, fp);
    fclose(fp);

    snap.lib_dir = "/private/var/hakios/cam3a";
    snap.daemon_ping_ok = true;
    snap.daemon_status = 0;
    snap.daemon_libs = 1u;
    snap.daemon_awb = 1u;
    snap.daemon_aec = 1u;
    snap.daemon_pdlib = 1u;
    snap.daemon_sessions = 2u;
    snap.daemon_f3a = 420ULL;
    snap.daemon_fpd = 99ULL;
    snap.daemon_m3_status_ok = true;
    snap.daemon_m3.mfnr_ready = 1u;
    snap.daemon_m3.hdr_ready = 1u;
    snap.daemon_m3.udc_ready = 1u;
    snap.daemon_m3.cur_rss_kb = 48128u;
    snap.daemon_m3.svm_live_kb = 0u;
    snap.daemon_m3.mf_shots_served = 7ULL;
    assert(cam3ad_m3_format_diag_json(&snap, jbuf, sizeof(jbuf)) > 0);
    fp = fopen(p_live, "wb");
    assert(fp != NULL);
    fputs(jbuf, fp);
    fclose(fp);

    char pbuf[512];
    assert(cam3ad_m3_format_ping_line(0, 1u, 1u, 1u, 1u, 2u, 420ULL, 99ULL, pbuf, sizeof(pbuf)) > 0);
    fp = fopen(p_ping, "wb");
    assert(fp != NULL);
    fputs(pbuf, fp);
    fclose(fp);

    printf("GATE4F_WAVE8_JOB_POOL_SVM_DIAG_PASS max_w=%d helpers=%u\n", max_w, expected_helpers);
    return 0;
}
'''


def gate4f_wave8_job_pool_svm_diag_json(repo: pathlib.Path, cc: str) -> None:
    import json
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    # Static readonly safety audit on cam3ad_main.c::run_cli_diag_json (strip C comments first)
    main_txt = (cam3ad / "cam3ad_main.c").read_text(encoding="utf-8")
    m_diag = re.search(r"static int\s+run_cli_diag_json\b(.*?)\nstatic int\s+run_selftest", main_txt, re.S)
    assert m_diag is not None, "run_cli_diag_json not found in cam3ad_main.c"
    diag_body = re.sub(r"/\*.*?\*/", "", m_diag.group(1), flags=re.S)
    diag_body = re.sub(r"//[^\n]*", "", diag_body)
    for forbidden in ("/dev/redwood", "O_RDWR", "O_WRONLY", "O_CREAT", "unlink(", "chmod(", "memorystatus_control"):
        assert forbidden not in diag_body, f"run_cli_diag_json must be strictly readonly (found {forbidden!r})"
    assert '"--diag-json"' in main_txt and '"--sock"' in main_txt, "Missing --diag-json / --sock CLI flags"

    with tempfile.TemporaryDirectory(prefix="m3f_g4f_") as td:
        tdp = pathlib.Path(td)
        src = tdp / "g4f.c"
        exe = tdp / "g4f_asan"
        src.write_text(GATE4F_HARNESS_C, encoding="utf-8", newline="\n")
        subprocess.run([
            cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            str(src),
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
            "-lm", "-lz", "-lpthread", "-o", str(exe),
        ], check=True, timeout=180)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        res = subprocess.run([str(exe), str(tdp)], env=env, check=True, capture_output=True, text=True, timeout=120)
        assert "GATE4F_WAVE8_JOB_POOL_SVM_DIAG_PASS" in res.stdout, res.stdout + res.stderr

        d_off = json.loads((tdp / "diag_offline.json").read_text(encoding="utf-8"))
        d_live = json.loads((tdp / "diag_live.json").read_text(encoding="utf-8"))
        ping_line = (tdp / "ping_line.txt").read_text(encoding="utf-8").strip()

        for obj in (d_off, d_live):
            assert obj["schema"] == "nx789j.cam3ad.diag.v1"
            assert obj["readonly"] is True
            assert obj["status"] == 0
            assert obj["job_pool_supported"] is True
            assert obj["resident_threads"] == 0
            assert obj["svm_cache_bytes"] == 0
            assert obj["ocl_kernels"] == 32
            assert obj["m3_ready"] is True
            assert obj["m4_ready"] is True
            assert obj["jetsam_soft_mb"] == 384
            assert obj["jetsam_hard_mb"] == 512
            assert obj["max_workers"] >= 1
        assert d_off["lib_dir"] == '/private/var/hakios/cam3a"test\\dir'
        assert d_off["daemon_ping_ok"] is False
        assert d_live["daemon_ping_ok"] is True and d_live["daemon_f3a"] == 420 and d_live["daemon_mf_shots"] == 7

        # Verify ping line stays 100% compatible with verify_cam_live.py::parse_cam3ad_ping()
        assert ping_line.startswith("CAM3AD_PING_OK ")
        kv = dict(tok.split("=", 1) for tok in ping_line.split() if "=" in tok)
        assert kv["status"] == "0" and kv["libs"] == "1" and kv["awb"] == "1" and kv["aec"] == "1"
        assert kv["pdlib"] == "1" and kv["sessions"] == "2" and kv["f3a"] == "420" and kv["fpd"] == "99"
        assert kv["job_pool"] == "1" and kv["m3_ready"] == "1" and kv["m4_ready"] == "1" and kv["resident_threads"] == "0"

        # If verify_cam_live.py exists in repo, verify live cross-module parser parity too
        vcl_path = repo / "scripts/cam_eval/verify_cam_live.py"
        if vcl_path.is_file():
            import importlib.util
            spec = importlib.util.spec_from_file_location("_vcl_check", str(vcl_path))
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                p_parsed = mod.parse_cam3ad_ping(ping_line)
                assert p_parsed["ok_banner"] is True and p_parsed["status"] == 0 and p_parsed["f3a"] == 420
                if hasattr(mod, "parse_cam3ad_diag_json"):
                    j_parsed = mod.parse_cam3ad_diag_json((tdp / "diag_live.json").read_text(encoding="utf-8"))
                    assert j_parsed["valid_json"] is True and j_parsed["status"] == 0
                    assert j_parsed["m3_ready"] is True and j_parsed["m4_ready"] is True
                    assert j_parsed["resident_threads"] == 0

        print("  [PASS] Gate 4F Wave 8 Job-Pool / SVM Slab Reuse / OOM Teardown / Readonly --diag-json & --ping (ASan+LSan+UBSan)")


GATE4G_HARNESS_C = r'''
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_stock_opencl_shim.h"

static uint64_t g4g_xorshift64(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

typedef void   *(*g4g_svm_alloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void    (*g4g_svm_free_fn)(void *, void *);
typedef void   *(*g4g_buf_create_fn)(void *, uint64_t, size_t, void *, int32_t *);
typedef int32_t (*g4g_mem_rel_fn)(void *);

typedef struct {
    int  *arr;
    int   inc;
    bool  do_nested;
} g4g_par_ctx_t;

static void g4g_par_nested_fn(int b, int e, int tid, void *vctx)
{
    (void)tid;
    int *a = (int *)vctx;
    for (int i = b; i < e; i++) a[i] += 1;
}

static void g4g_par_fn(int b, int e, int tid, void *vctx)
{
    (void)tid;
    g4g_par_ctx_t *c = (g4g_par_ctx_t *)vctx;
    for (int i = b; i < e; i++) {
        c->arr[i] += c->inc;
    }
    if (c->do_nested && tid == 0) {
        int tmp[64];
        memset(tmp, 0, sizeof(tmp));
        cam3ad_ocl_parallel_for_tid(64, 8, g4g_par_nested_fn, tmp);
        for (int i = 0; i < 64; i++) assert(tmp[i] == 1);
    }
}

typedef struct {
    void   *ptr;
    size_t  sz;
    uint8_t tag;
} g4g_slot_t;

typedef struct {
    int               tid;
    uint64_t          seed;
    g4g_svm_alloc_fn  salloc;
    g4g_svm_free_fn   sfree;
    g4g_buf_create_fn bcreate;
    g4g_mem_rel_fn    brel;
    uint64_t          ops_done;
} g4g_mt_arg_t;

static void *g4g_mt_worker(void *varg)
{
    g4g_mt_arg_t *a = (g4g_mt_arg_t *)varg;
    uint64_t rng = a->seed;
    g4g_slot_t svms[8];
    g4g_slot_t bufs[4];
    memset(svms, 0, sizeof(svms));
    memset(bufs, 0, sizeof(bufs));
    int n_svm = 0, n_buf = 0, depth = 0;
    const size_t svm_sizes[6] = { 128u, 8192u, 65536u, 131072u, 262144u, 524288u };
    const size_t buf_sizes[4] = { 256u, 16384u, 65536u, 262144u };
    int arr[256];

    for (int step = 0; step < 2500; step++) {
        uint64_t r = g4g_xorshift64(&rng);
        unsigned op = (unsigned)(r % 100u);
        if (op < 10u) {
            if (depth == 0 || (depth < 2 && ((r >> 8) & 1u))) {
                cam3ad_ocl_job_scope_begin();
                depth++;
            } else {
                cam3ad_ocl_job_scope_end();
                depth--;
            }
        } else if (op < 40u && n_svm < 8) {
            size_t sz = svm_sizes[(r >> 8) % 6u];
            void *p = a->salloc(NULL, 0u, sz, 64u);
            if (p != NULL) {
                uint8_t tag = (uint8_t)((a->tid * 37 + step) & 0xff);
                uint8_t *bp = (uint8_t *)p;
                bp[0] = tag;
                bp[sz - 1u] = (uint8_t)(tag ^ 0xa5u);
                svms[n_svm].ptr = p;
                svms[n_svm].sz  = sz;
                svms[n_svm].tag = tag;
                n_svm++;
            }
        } else if (op < 68u && n_svm > 0) {
            int idx = (int)((r >> 8) % (uint64_t)n_svm);
            uint8_t *bp = (uint8_t *)svms[idx].ptr;
            assert(bp[0] == svms[idx].tag);
            assert(bp[svms[idx].sz - 1u] == (uint8_t)(svms[idx].tag ^ 0xa5u));
            a->sfree(NULL, svms[idx].ptr);
            svms[idx] = svms[n_svm - 1];
            n_svm--;
        } else if (op < 78u && n_buf < 4) {
            size_t sz = buf_sizes[(r >> 8) % 4u];
            int32_t err = 0;
            void *m = a->bcreate(NULL, 0u, sz, NULL, &err);
            if (m != NULL) {
                assert(err == CAM3AD_CL_SUCCESS);
                bufs[n_buf].ptr = m;
                bufs[n_buf].sz  = sz;
                n_buf++;
            }
        } else if (op < 88u && n_buf > 0) {
            int idx = (int)((r >> 8) % (uint64_t)n_buf);
            assert(a->brel(bufs[idx].ptr) == CAM3AD_CL_SUCCESS);
            bufs[idx] = bufs[n_buf - 1];
            n_buf--;
        } else if (op < 96u) {
            int cnt = 32 + (int)((r >> 8) % 225u);
            memset(arr, 0, (size_t)cnt * sizeof(int));
            g4g_par_ctx_t pctx = { arr, 3, (step % 32) == 0 };
            cam3ad_ocl_parallel_for_tid(cnt, 16, g4g_par_fn, &pctx);
            for (int i = 0; i < cnt; i++) assert(arr[i] == 3);
        } else {
            size_t lim = ((r >> 8) & 1u) ? (4u * 1024u * 1024u) : (16u * 1024u * 1024u);
            cam3ad_stock_opencl_set_mem_limit(lim);
        }
        a->ops_done++;
    }

    for (int i = 0; i < n_svm; i++) a->sfree(NULL, svms[i].ptr);
    for (int i = 0; i < n_buf; i++) assert(a->brel(bufs[i].ptr) == CAM3AD_CL_SUCCESS);
    while (depth > 0) {
        cam3ad_ocl_job_scope_end();
        depth--;
    }
    return NULL;
}

static uint32_t g4g_mock_rss_kb(void *u)
{
    (void)u;
    return 48000u; /* Nominal 48 MiB baseline so 8F MFNR exercises full uncapped burst */
}

int main(void)
{
    g4g_svm_alloc_fn  salloc  = (g4g_svm_alloc_fn)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
    g4g_svm_free_fn   sfree   = (g4g_svm_free_fn)cam3ad_stock_opencl_lookup_sym("clSVMFree");
    g4g_buf_create_fn bcreate = (g4g_buf_create_fn)cam3ad_stock_opencl_lookup_sym("clCreateBuffer");
    g4g_mem_rel_fn    brel    = (g4g_mem_rel_fn)cam3ad_stock_opencl_lookup_sym("clReleaseMemObject");
    assert(salloc && sfree && bcreate && brel);

    const int max_w = cam3ad_ocl_get_max_workers();
    const uint32_t expected_helpers = (max_w >= 2) ? (uint32_t)(max_w - 1) : 0u;

    /* ---- Part A1: 50,000-step deterministic xorshift64 job-pool / OOM / SVM-cache fuzz ---- */
    cam3ad_stock_opencl_set_mem_limit(0u);
    cam3ad_stock_opencl_reset_stats();
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);

    uint64_t rng = 0x58A9C3F19B2D4E71ULL;
    g4g_slot_t svms[48];
    g4g_slot_t bufs[24];
    memset(svms, 0, sizeof(svms));
    memset(bufs, 0, sizeof(bufs));
    int n_svm = 0, n_buf = 0, scope_depth = 0;
    uint64_t tracked_svm = 0ULL, tracked_buf = 0ULL;
    size_t cur_limit = 0u;
    uint64_t n_scope_cycles = 0ULL, n_svm_ok = 0ULL, n_svm_oom = 0ULL;
    uint64_t n_buf_ok = 0ULL, n_buf_oom = 0ULL, n_par_runs = 0ULL, n_lim_chg = 0ULL;

    const size_t svm_sizes[8] = {
        64u, 4096u, 65536u, 131072u, 262144u, 524288u, 1048576u, 2097152u
    };
    const size_t buf_sizes[5] = { 256u, 8192u, 65536u, 262144u, 1048576u };
    const size_t lim_choices[7] = {
        0u, 65536u, 524288u, 1048576u, 2097152u, 4194304u, 8388608u
    };
    int par_arr[1024];

    for (int step = 0; step < 50000; step++) {
        uint64_t r = g4g_xorshift64(&rng);
        unsigned op = (unsigned)(r % 100u);

        if (op < 6u) {
            /* Nested scope depth 0..4; throttle 0<->1 pthread spawn/join churn to ~1% of steps */
            bool want_up = (scope_depth == 0) ? (((r >> 8) % 4u) == 0u)
                         : (scope_depth >= 4) ? false
                         : (((r >> 8) & 1u) != 0u);
            if (want_up) {
                cam3ad_ocl_job_scope_begin();
                scope_depth++;
            } else if (scope_depth > 0) {
                if (scope_depth > 1 || ((r >> 10) % 4u) == 0u) {
                    cam3ad_ocl_job_scope_end();
                    scope_depth--;
                    if (scope_depth == 0) n_scope_cycles++;
                }
            }
        } else if (op < 35u) {
            if (n_svm < 48) {
                size_t sz = svm_sizes[(r >> 8) % 8u];
                uint32_t align = ((r >> 12) & 1u) ? 64u : 256u;
                void *p = salloc(NULL, 0u, sz, align);
                if (p != NULL) {
                    assert(((uintptr_t)p & (uintptr_t)(align - 1u)) == 0u);
                    uint8_t tag = (uint8_t)((step ^ (int)(r >> 16)) & 0xff);
                    uint8_t *bp = (uint8_t *)p;
                    bp[0] = tag;
                    bp[sz - 1u] = (uint8_t)(tag ^ 0x5au);
                    svms[n_svm].ptr = p;
                    svms[n_svm].sz  = sz;
                    svms[n_svm].tag = tag;
                    n_svm++;
                    tracked_svm += (uint64_t)sz;
                    n_svm_ok++;
                    if (cur_limit > 0u) {
                        assert(tracked_svm + tracked_buf <= (uint64_t)cur_limit);
                        assert(tracked_svm + tracked_buf + cam3ad_ocl_svm_cache_bytes() <= (uint64_t)cur_limit);
                    }
                } else {
                    assert(cur_limit > 0u && (tracked_svm + tracked_buf + (uint64_t)sz > (uint64_t)cur_limit));
                    n_svm_oom++;
                }
            }
        } else if (op < 64u) {
            if (n_svm > 0) {
                int idx = (int)((r >> 8) % (uint64_t)n_svm);
                uint8_t *bp = (uint8_t *)svms[idx].ptr;
                assert(bp[0] == svms[idx].tag);
                assert(bp[svms[idx].sz - 1u] == (uint8_t)(svms[idx].tag ^ 0x5au));
                sfree(NULL, svms[idx].ptr);
                tracked_svm -= (uint64_t)svms[idx].sz;
                svms[idx] = svms[n_svm - 1];
                n_svm--;
            }
        } else if (op < 76u) {
            if (n_buf < 24) {
                size_t sz = buf_sizes[(r >> 8) % 5u];
                int32_t err = 0;
                void *m = bcreate(NULL, 0u, sz, NULL, &err);
                if (m != NULL) {
                    assert(err == CAM3AD_CL_SUCCESS);
                    bufs[n_buf].ptr = m;
                    bufs[n_buf].sz  = sz;
                    n_buf++;
                    tracked_buf += (uint64_t)sz;
                    n_buf_ok++;
                    if (cur_limit > 0u) {
                        assert(tracked_svm + tracked_buf <= (uint64_t)cur_limit);
                        assert(tracked_svm + tracked_buf + cam3ad_ocl_svm_cache_bytes() <= (uint64_t)cur_limit);
                    }
                } else {
                    assert(err == CAM3AD_CL_OUT_OF_HOST_MEMORY);
                    assert(cur_limit > 0u && (tracked_svm + tracked_buf + (uint64_t)sz > (uint64_t)cur_limit));
                    n_buf_oom++;
                }
            }
        } else if (op < 88u) {
            if (n_buf > 0) {
                int idx = (int)((r >> 8) % (uint64_t)n_buf);
                assert(brel(bufs[idx].ptr) == CAM3AD_CL_SUCCESS);
                tracked_buf -= (uint64_t)bufs[idx].sz;
                bufs[idx] = bufs[n_buf - 1];
                n_buf--;
            }
        } else if (op < 94u) {
            cur_limit = lim_choices[(r >> 8) % 7u];
            cam3ad_stock_opencl_set_mem_limit(cur_limit);
            n_lim_chg++;
            if (cur_limit > 0u) {
                uint64_t live = tracked_svm + tracked_buf;
                uint64_t cb = cam3ad_ocl_svm_cache_bytes();
                if (live >= (uint64_t)cur_limit) {
                    assert(cb == 0ULL);
                } else {
                    assert(live + cb <= (uint64_t)cur_limit);
                }
            }
        } else {
            int cnt = 1 + (int)((r >> 8) % 1024u);
            int min_w = 1 + (int)((r >> 18) % 64u);
            memset(par_arr, 0, (size_t)cnt * sizeof(int));
            g4g_par_ctx_t pctx = { par_arr, 7, (n_par_runs % 8u) == 0u };
            cam3ad_ocl_parallel_for_tid(cnt, min_w, g4g_par_fn, &pctx);
            for (int i = 0; i < cnt; i++) assert(par_arr[i] == 7);
            n_par_runs++;
        }

        if ((step % 100) == 0 || scope_depth == 0) {
            assert(cam3ad_ocl_job_pool_active_workers() == (scope_depth > 0 ? expected_helpers : 0u));
            if (scope_depth == 0) {
                assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
            }
            cam3ad_stock_opencl_stats_t st;
            cam3ad_stock_opencl_get_stats(&st);
            assert(st.svm_live_bytes == tracked_svm);
            assert(st.buf_live_bytes == tracked_buf);
        }
    }

    for (int i = 0; i < n_svm; i++) {
        uint8_t *bp = (uint8_t *)svms[i].ptr;
        assert(bp[0] == svms[i].tag);
        assert(bp[svms[i].sz - 1u] == (uint8_t)(svms[i].tag ^ 0x5au));
        sfree(NULL, svms[i].ptr);
    }
    for (int i = 0; i < n_buf; i++) assert(brel(bufs[i].ptr) == CAM3AD_CL_SUCCESS);
    while (scope_depth > 0) {
        cam3ad_ocl_job_scope_end();
        scope_depth--;
    }
    cam3ad_stock_opencl_set_mem_limit(0u);

    cam3ad_stock_opencl_stats_t st;
    cam3ad_stock_opencl_get_stats(&st);
    assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(n_svm_ok > 5000ULL && n_svm_oom > 100ULL && n_buf_ok > 1000ULL && n_par_runs > 1000ULL);

    /* ---- Part A2: 4-thread concurrent scope / parallel_for / SVM / OOM-limit stress ---- */
    pthread_t th[4];
    g4g_mt_arg_t mt[4];
    for (int t = 0; t < 4; t++) {
        mt[t].tid      = t;
        mt[t].seed     = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)(t + 1) * 0xBF58476D1CE4E5B9ULL);
        mt[t].salloc   = salloc;
        mt[t].sfree    = sfree;
        mt[t].bcreate  = bcreate;
        mt[t].brel     = brel;
        mt[t].ops_done = 0ULL;
        assert(pthread_create(&th[t], NULL, g4g_mt_worker, &mt[t]) == 0);
    }
    uint64_t mt_total = 0ULL;
    for (int t = 0; t < 4; t++) {
        assert(pthread_join(th[t], NULL) == 0);
        assert(mt[t].ops_done == 2500ULL);
        mt_total += mt[t].ops_done;
    }
    cam3ad_stock_opencl_set_mem_limit(0u);
    cam3ad_stock_opencl_get_stats(&st);
    assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);

    /* ---- Part B: 12-Shot Alternating Burst Residency Steady-State Regression ---- */
    const uint32_t W = 256u, H = 192u;
    const uint32_t stride = (W * 5u) / 4u;
    const uint32_t slot_bytes = stride * H;
    const size_t shm_bytes = (size_t)slot_bytes * 8u;
    uint8_t *mf_shm = (uint8_t *)calloc(1u, shm_bytes);
    uint16_t *tmp_u16 = (uint16_t *)malloc((size_t)W * (size_t)H * sizeof(uint16_t));
    uint8_t *out_raw10 = (uint8_t *)malloc((size_t)slot_bytes);
    uint8_t *ref_raw10[4] = { NULL, NULL, NULL, NULL };
    assert(mf_shm && tmp_u16 && out_raw10);
    for (int k = 0; k < 4; k++) {
        ref_raw10[k] = (uint8_t *)malloc((size_t)slot_bytes);
        assert(ref_raw10[k] != NULL);
    }

    /* Populate 8 deterministic packed RAW10 frames (slots 0..5 normal w/ highlight clip, slots 6..7 short -2EV) */
    for (uint32_t f = 0u; f < 8u; f++) {
        const bool is_short = (f >= 6u);
        uint64_t frng = 0x123456789ABCDEF0ULL + (uint64_t)f * 0x10001u;
        for (uint32_t y = 0u; y < H; y++) {
            for (uint32_t x = 0u; x < W; x++) {
                int base = 180 + (int)((x * 3u + y * 2u) & 255u);
                if (x >= 96u && x < 160u && y >= 64u && y < 128u) base = 1020; /* bright highlight patch */
                int v = is_short ? (64 + (base - 64) / 4) : base;
                int n = (int)(g4g_xorshift64(&frng) % 15u) - 7;
                v += n;
                if (v < 64) v = 64;
                if (v > 1023) v = 1023;
                tmp_u16[(size_t)y * (size_t)W + (size_t)x] = (uint16_t)v;
            }
        }
        assert(cam3ad_m3_pack_mipi_raw10(tmp_u16, W, H, stride, mf_shm + (size_t)f * (size_t)slot_bytes) == 0);
    }
    free(tmp_u16);

    cam3ad_m3_m4_fusion_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.get_rss_kb = g4g_mock_rss_kb;

    uint32_t rss_after[12];
    uint32_t ref_bytes[4] = { 0u, 0u, 0u, 0u };
    char jbuf[4096];
    for (int shot = 0; shot < 12; shot++) {
        cam3ad_m3_mf_req_t req;
        memset(&req, 0, sizeof(req));
        req.frame_id = (uint64_t)(shot + 1);
        req.camera_id = 0u;
        req.width = W;
        req.height = H;
        req.stride = stride;
        req.bayer = 0u;
        req.black_level = 64u;
        req.white_level = 1023u;
        req.total_shm_bytes = (uint32_t)shm_bytes;
        req.flags = CAM3AD_M3_MF_F_SKIP_M4_ISP | CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
        req.wb_r = 1.85f; req.wb_g = 1.0f; req.wb_b = 1.55f;
        req.hdr_gain = 4.0f;
        req.adrc_gain = 1.6f;

        const int kind = shot % 4;
        if (kind == 0) {
            req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
            req.flags |= CAM3AD_M3_MF_F_NIGHT_MODE;
            req.num_normal = 8u;
            req.num_short  = 0u;
            for (uint32_t i = 0u; i < 8u; i++) {
                req.slots[i].shm_offset  = (i < 6u ? i : (i - 6u)) * slot_bytes;
                req.slots[i].byte_length = slot_bytes;
                req.slots[i].sensor_gain = 16.0f;
                req.slots[i].digital_gain = 1.0f;
                req.slots[i].iso = 3200;
                req.slots[i].is_short = 0u;
            }
        } else if (kind == 1) {
            req.route = CAM3AD_M3_ROUTE_STAGE3_DGHDR;
            req.num_normal = 3u;
            req.num_short  = 2u;
            for (uint32_t i = 0u; i < 3u; i++) {
                req.slots[i].shm_offset  = i * slot_bytes;
                req.slots[i].byte_length = slot_bytes;
                req.slots[i].sensor_gain = 4.0f;
                req.slots[i].digital_gain = 1.0f;
                req.slots[i].iso = 800;
                req.slots[i].is_short = 0u;
            }
            for (uint32_t i = 0u; i < 2u; i++) {
                req.slots[3u + i].shm_offset  = (6u + i) * slot_bytes;
                req.slots[3u + i].byte_length = slot_bytes;
                req.slots[3u + i].sensor_gain = 1.0f;
                req.slots[3u + i].digital_gain = 1.0f;
                req.slots[3u + i].iso = 200;
                req.slots[3u + i].is_short = 1u;
            }
        } else if (kind == 2) {
            req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
            req.num_normal = 5u;
            req.num_short  = 0u;
            for (uint32_t i = 0u; i < 5u; i++) {
                req.slots[i].shm_offset  = i * slot_bytes;
                req.slots[i].byte_length = slot_bytes;
                req.slots[i].sensor_gain = 4.0f;
                req.slots[i].digital_gain = 1.0f;
                req.slots[i].iso = 800;
                req.slots[i].is_short = 0u;
            }
        } else {
            req.route = CAM3AD_M3_ROUTE_STAGE3_HDR;
            req.num_normal = 1u;
            req.num_short  = 1u;
            req.slots[0].shm_offset  = 0u;
            req.slots[0].byte_length = slot_bytes;
            req.slots[0].sensor_gain = 2.0f;
            req.slots[0].digital_gain = 1.0f;
            req.slots[0].iso = 400;
            req.slots[0].is_short = 0u;
            req.slots[1].shm_offset  = 6u * slot_bytes;
            req.slots[1].byte_length = slot_bytes;
            req.slots[1].sensor_gain = 1.0f;
            req.slots[1].digital_gain = 1.0f;
            req.slots[1].iso = 100;
            req.slots[1].is_short = 1u;
        }

        memset(out_raw10, 0xCC, (size_t)slot_bytes);
        cam3ad_m3_mf_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        int rc = cam3ad_m3_m4_execute_multiframe(&ops, &req, mf_shm, shm_bytes,
                                                 out_raw10, slot_bytes, &resp);
        assert(rc == 0 && resp.status == 0);
        assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
        assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u);
        assert(resp.out_bytes == slot_bytes && resp.ocl_dispatches > 0u);
        assert(cam3ad_ocl_job_pool_active_workers() == 0u);
        assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
        cam3ad_stock_opencl_get_stats(&st);
        assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);

        /* Verify readonly --diag-json telemetry parity after every shot */
        cam3ad_m3_diag_snapshot_t dsnap;
        memset(&dsnap, 0, sizeof(dsnap));
        dsnap.lib_dir = "/private/var/hakios/cam3a";
        dsnap.ipc_sock = "/private/var/tmp/cam3ad.sock";
        dsnap.m3_ready = true;
        dsnap.m4_ready = true;
        dsnap.daemon_status = -1;
        assert(cam3ad_m3_format_diag_json(&dsnap, jbuf, sizeof(jbuf)) > 0);
        assert(strstr(jbuf, "\"resident_threads\": 0") != NULL);
        assert(strstr(jbuf, "\"svm_cache_bytes\": 0") != NULL);

        /* Verify 0-byte cross-shot recycled-slab contamination across Cycles 1..3 */
        if (shot < 4) {
            memcpy(ref_raw10[kind], out_raw10, (size_t)slot_bytes);
            ref_bytes[kind] = resp.out_bytes;
        } else {
            assert(resp.out_bytes == ref_bytes[kind]);
            assert(memcmp(out_raw10, ref_raw10[kind], (size_t)slot_bytes) == 0);
        }
        rss_after[shot] = cam3ad_m3_get_rss_kb();
    }

    /* Steady-state RSS must plateau across cycles (no unbounded growth between Cycle 1 and Cycle 3) */
    assert(rss_after[11] <= rss_after[3] + 32768u);

    for (int k = 0; k < 4; k++) free(ref_raw10[k]);
    free(out_raw10);
    free(mf_shm);

    printf("GATE4G_WAVE9_50K_FUZZ_BURST_PASS steps=50000 mt_ops=%llu scope_cycles=%llu "
           "svm_ok=%llu svm_oom=%llu buf_ok=%llu buf_oom=%llu par_runs=%llu lim_chg=%llu "
           "shots=12 rss_c1_kb=%u rss_c3_kb=%u\n",
           (unsigned long long)mt_total, (unsigned long long)n_scope_cycles,
           (unsigned long long)n_svm_ok, (unsigned long long)n_svm_oom,
           (unsigned long long)n_buf_ok, (unsigned long long)n_buf_oom,
           (unsigned long long)n_par_runs, (unsigned long long)n_lim_chg,
           rss_after[3], rss_after[11]);
    return 0;
}
'''


def gate4g_wave9_50k_fuzz_and_burst_steadystate(repo: pathlib.Path, cc: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"
    compilers = find_host_compilers(cc)
    assert len(compilers) >= 1

    with tempfile.TemporaryDirectory(prefix="m3f_g4g_") as td:
        tdp = pathlib.Path(td)
        src = tdp / "g4g.c"
        src.write_text(GATE4G_HARNESS_C, encoding="utf-8", newline="\n")
        tc_names: list[str] = []
        last_line = ""
        for idx, (label, tc) in enumerate(compilers):
            exe = tdp / f"g4g_asan_{idx}"
            subprocess.run([
                tc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src),
                str(cam3ad / "cam3ad_m3_m4_fusion.c"),
                str(cam3ad / "cam3ad_stock_opencl_shim.c"),
                str(cam3ad / "cam3ad_mfnr_network.c"),
                str(cam3ad / "bionic_elf.c"),
                str(cam3ad / "bionic_shims.c"),
                "-lm", "-lz", "-lpthread", "-o", str(exe),
            ], check=True, timeout=180)
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            res = subprocess.run([str(exe)], env=env, check=False, capture_output=True, text=True, timeout=180)
            assert res.returncode == 0 and "GATE4G_WAVE9_50K_FUZZ_BURST_PASS" in res.stdout, (
                f"[{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
            last_line = [ln.strip() for ln in res.stdout.splitlines() if "GATE4G_WAVE9_50K_FUZZ_BURST_PASS" in ln][0]
            tc_names.append(label)
        print(f"  [PASS] Gate 4G Dual-Compiler ({'+'.join(tc_names)}) 50k x {len(tc_names)} Strict ASan+LSan+UBSan Job-Pool/OOM/SVM Fuzz + 12-Shot Burst: {last_line}")


GATE4H_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

#define G4H_CAM3AD_MAGIC   0x43334144u
#define G4H_CAM3AD_VERSION 1u
#define G4H_CAM3AD_OP_PING 1u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t payload_bytes;
} g4h_wire_hdr_t;

typedef struct {
    int32_t  status;
    uint32_t libs_loaded;
    uint32_t awb_ready;
    uint32_t aec_ready;
    uint32_t pdlib_ready;
    uint32_t sessions;
    uint64_t frames_3a;
    uint64_t frames_pd;
} g4h_wire_ping_t;

_Static_assert(sizeof(g4h_wire_hdr_t) == 16u, "g4h_wire_hdr_t must be 16 B");
_Static_assert(sizeof(g4h_wire_ping_t) == 40u, "g4h_wire_ping_t must be 40 B");

static uint64_t g4h_rng(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static uint32_t g4h_mock_rss_kb(void *u) { (void)u; return 48000u; }

static int g4h_write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0u) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int g4h_read_all(int fd, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    while (n > 0u) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

typedef struct {
    int  lfd;
    bool malformed_mode;
    int  served;
} g4h_srv_arg_t;

static void *g4h_unix_srv_thread(void *varg)
{
    g4h_srv_arg_t *a = (g4h_srv_arg_t *)varg;
    for (int conn = 0; conn < 2; conn++) {
        int cfd = accept(a->lfd, NULL, NULL);
        if (cfd < 0) break;
        g4h_wire_hdr_t req;
        if (g4h_read_all(cfd, &req, sizeof(req)) == 0 && req.magic == G4H_CAM3AD_MAGIC) {
            if (a->malformed_mode) {
                if (conn == 0) {
                    g4h_wire_hdr_t bad = { 0xDEADBEEFu, 1u, req.op, 40u };
                    (void)g4h_write_all(cfd, &bad, sizeof(bad));
                }
                /* conn == 1: immediate EOF / truncated reply */
            } else if (req.op == G4H_CAM3AD_OP_PING) {
                g4h_wire_ping_t presp;
                memset(&presp, 0, sizeof(presp));
                presp.status      = 0;
                presp.libs_loaded = 1u;
                presp.awb_ready   = 1u;
                presp.aec_ready   = 1u;
                presp.pdlib_ready = 1u;
                presp.sessions    = 3u;
                presp.frames_3a   = 1337ULL;
                presp.frames_pd   = 256ULL;
                g4h_wire_hdr_t rh = { G4H_CAM3AD_MAGIC, G4H_CAM3AD_VERSION, G4H_CAM3AD_OP_PING, (uint32_t)sizeof(presp) };
                (void)g4h_write_all(cfd, &rh, sizeof(rh));
                (void)g4h_write_all(cfd, &presp, sizeof(presp));
                a->served++;
            } else if (req.op == CAM3AD_OP_M3_STATUS) {
                cam3ad_m3_status_resp_t mresp;
                memset(&mresp, 0, sizeof(mresp));
                mresp.status            = 0;
                mresp.udc_ready         = 1u;
                mresp.mfnr_ready        = 1u;
                mresp.hdr_ready         = 1u;
                mresp.ocl_kernels       = 32u;
                mresp.cur_rss_kb        = 51200u;
                mresp.svm_live_kb       = 0u;
                mresp.svm_peak_kb       = 12584u;
                mresp.jetsam_soft_mb    = CAM3AD_M3_JETSAM_SOFT_MB;
                mresp.jetsam_hard_mb    = CAM3AD_M3_JETSAM_HARD_MB;
                mresp.mf_shots_served   = 19ULL;
                mresp.udc_frames_served = 4ULL;
                g4h_wire_hdr_t rh = { G4H_CAM3AD_MAGIC, G4H_CAM3AD_VERSION, CAM3AD_OP_M3_STATUS, (uint32_t)sizeof(mresp) };
                (void)g4h_write_all(cfd, &rh, sizeof(rh));
                (void)g4h_write_all(cfd, &mresp, sizeof(mresp));
                a->served++;
            }
        }
        close(cfd);
    }
    return NULL;
}

static int g4h_bind_unix(const char *path)
{
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1u);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void g4h_write_file(const char *path, const char *s)
{
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    fputs(s, fp);
    fclose(fp);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    assert(argc >= 4);
    const char *out_dir  = argv[1];
    const char *libs4_dir = argv[2];
    const char *libs6_dir = argv[3];

    /* ---- Part A: 1,500-case Malformed-SHM / Truncated-Frame / OOM / Extreme-Param Fuzz ---- */
    const uint32_t W = 128u, H = 96u;
    const uint32_t stride = (W * 5u) / 4u;
    const uint32_t slot_bytes = stride * H;
    const size_t shm_bytes = (size_t)slot_bytes * 8u;
    uint8_t  *mf_shm    = (uint8_t *)calloc(1u, shm_bytes);
    uint16_t *tmp_u16   = (uint16_t *)malloc((size_t)W * (size_t)H * sizeof(uint16_t));
    uint8_t  *out_raw10 = (uint8_t *)malloc((size_t)slot_bytes);
    assert(mf_shm && tmp_u16 && out_raw10);

    uint64_t rng = 0x71E4B20C93A5D6F1ULL;
    for (uint32_t f = 0u; f < 8u; f++) {
        for (uint32_t i = 0u; i < W * H; i++) {
            uint16_t v = (uint16_t)(120u + ((i * 7u + f * 13u) & 511u));
            tmp_u16[i] = (f >= 6u) ? (uint16_t)(64u + (v - 64u) / 4u) : v;
        }
        assert(cam3ad_m3_pack_mipi_raw10(tmp_u16, W, H, stride, mf_shm + (size_t)f * slot_bytes) == 0);
    }
    free(tmp_u16);

    cam3ad_m3_m4_fusion_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.get_rss_kb = g4h_mock_rss_kb;

    /* NULL pointer boundary checks */
    cam3ad_m3_mf_req_t base_req;
    memset(&base_req, 0, sizeof(base_req));
    cam3ad_m3_mf_resp_t resp;
    assert(cam3ad_m3_m4_execute_multiframe(&ops, NULL, mf_shm, shm_bytes, out_raw10, slot_bytes, &resp) < 0);
    assert(cam3ad_m3_m4_execute_multiframe(&ops, &base_req, NULL, shm_bytes, out_raw10, slot_bytes, &resp) < 0);
    assert(cam3ad_m3_m4_execute_multiframe(&ops, &base_req, mf_shm, shm_bytes, NULL, slot_bytes, &resp) < 0);
    assert(cam3ad_m3_m4_execute_multiframe(&ops, &base_req, mf_shm, shm_bytes, out_raw10, slot_bytes, NULL) < 0);

    uint32_t rejected = 0u, oom_rejected = 0u, sanitized_ok = 0u;
    const uint32_t bad_dims[8] = { 0u, 1u, 7u, 63u, 65u, 70u, 130u, 4097u };
    const size_t   oom_caps[4] = { 512u, 1024u, 2048u, 4096u };
    const float    bad_floats[6] = { NAN, INFINITY, -INFINITY, 0.0f, -5.0f, 1e20f };

    for (int step = 0; step < 1500; step++) {
        uint64_t r = g4h_rng(&rng);
        cam3ad_m3_mf_req_t req;
        memset(&req, 0, sizeof(req));
        req.frame_id = (uint64_t)(step + 1);
        req.camera_id = (uint32_t)(r & 3u);
        req.route = CAM3AD_M3_ROUTE_STAGE3_DGHDR;
        req.width = W;
        req.height = H;
        req.stride = stride;
        req.bayer = (uint32_t)((r >> 2) & 3u);
        req.black_level = 64u;
        req.white_level = 1023u;
        req.num_normal = 2u;
        req.num_short  = 1u;
        req.total_shm_bytes = (uint32_t)shm_bytes;
        req.flags = CAM3AD_M3_MF_F_SKIP_M4_ISP | CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
        req.wb_r = 1.8f; req.wb_g = 1.0f; req.wb_b = 1.5f;
        req.hdr_gain = 4.0f; req.adrc_gain = 1.5f;
        for (uint32_t i = 0u; i < 3u; i++) {
            req.slots[i].shm_offset  = (i < 2u ? i : 6u) * slot_bytes;
            req.slots[i].byte_length = slot_bytes;
            req.slots[i].sensor_gain = 4.0f;
            req.slots[i].digital_gain = 1.0f;
            req.slots[i].iso = (i < 2u) ? 800 : 200;
            req.slots[i].is_short = (i < 2u) ? 0u : 1u;
        }

        size_t   pass_shm_sz = shm_bytes;
        uint32_t pass_out_cap = slot_bytes;
        bool     must_reject = true;
        unsigned mode = (unsigned)(step % 15);

        switch (mode) {
        case 0: /* Truncated SHM smaller than slot end */
            pass_shm_sz = (size_t)(r % (uint64_t)(slot_bytes * 2u));
            break;
        case 1: /* 32-bit wraparound shm_offset + byte_length */
            req.slots[0].shm_offset  = 0xFFFFF000u;
            req.slots[0].byte_length = 0x2000u;
            break;
        case 2: /* Truncated slot byte_length < stride * height */
            req.slots[1].byte_length = slot_bytes - 1u - (uint32_t)(r % 128u);
            break;
        case 3: /* Invalid width/height */
            if (r & 1u) req.width  = bad_dims[(r >> 4) % 8u];
            else        req.height = bad_dims[(r >> 4) % 8u];
            break;
        case 4: /* Undersized non-zero stride */
            req.stride = 1u + (uint32_t)(r % (uint64_t)(stride - 1u));
            break;
        case 5: /* num_normal == 0, > MAX, or uint32 wraparound */
            if ((r % 3u) == 0u) req.num_normal = 0u;
            else if ((r % 3u) == 1u) req.num_normal = CAM3AD_M3_MAX_NORMAL_FRAMES + 1u + (uint32_t)(r % 4u);
            else { req.num_normal = 0xFFFFFFFEu; req.num_short = 3u; }
            break;
        case 6: /* num_short > MAX or total > MAX */
            if (r & 1u) req.num_short = CAM3AD_M3_MAX_SHORT_FRAMES + 1u;
            else { req.num_normal = 7u; req.num_short = 2u; }
            break;
        case 7: /* All slots marked is_short=1 => n_norm_found == 0 */
            req.slots[0].is_short = 1u;
            req.slots[1].is_short = 1u;
            break;
        case 8: /* Inverted black/white levels */
            req.black_level = 1023u;
            req.white_level = 64u;
            must_reject = false; /* Orchestrator defaults wl<=bl safely to 64/1023; verify 0 crash/UB/leak */
            break;
        case 9: /* Undersized out_cap with SKIP_M4_ISP */
            pass_out_cap = (uint32_t)(r % (uint64_t)slot_bytes);
            break;
        case 10: /* Missing render_m4_still callback when !SKIP_M4_ISP */
            req.flags &= ~CAM3AD_M3_MF_F_SKIP_M4_ISP;
            break;
        case 11: /* OOM rejection inside MFNR (2..8F) via tight SVM cap */
            req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
            req.num_normal = 2u + (uint32_t)(r % 7u);
            req.num_short = 0u;
            for (uint32_t i = 0u; i < req.num_normal; i++) {
                req.slots[i].shm_offset  = (i % 6u) * slot_bytes;
                req.slots[i].byte_length = slot_bytes;
                req.slots[i].sensor_gain = 8.0f;
                req.slots[i].digital_gain = 1.0f;
                req.slots[i].iso = 1600;
                req.slots[i].is_short = 0u;
            }
            /* Pass tiny SVM budget directly via tight pre-set cap on Stage 2 exec */
            cam3ad_stock_opencl_set_mem_limit(oom_caps[(r >> 4) % 4u]);
            must_reject = false; /* execute_multiframe sets plan.ocl_mem_limit_bytes; we also test direct OOM below */
            break;
        case 12: /* Direct OOM on cam3ad_m3_exec_stock_ocl_{mfnr,hdr}_raw under tight cap */
        {
            uint16_t *f0 = (uint16_t *)calloc((size_t)W * H, sizeof(uint16_t));
            uint16_t *f1 = (uint16_t *)calloc((size_t)W * H, sizeof(uint16_t));
            uint16_t *fo = (uint16_t *)calloc((size_t)W * H, sizeof(uint16_t));
            assert(f0 && f1 && fo);
            uint16_t *nf[2] = { f0, f1 };
            uint16_t *sf[2] = { f1, f0 };
            const float wb[4] = { 1.8f, 1.0f, 1.0f, 1.5f };
            cam3ad_stock_opencl_set_mem_limit(oom_caps[(r >> 4) % 4u]);
            int orc;
            if (r & 1u) {
                orc = cam3ad_m3_exec_stock_ocl_mfnr_raw(nf, 2u, W, H, 0, NX_MFNR_MODE_NIGHT,
                                                        3200, 64.0f, 1023.0f, 0, fo, NULL);
            } else {
                orc = cam3ad_m3_exec_stock_ocl_hdr_raw(nf, 2u, sf, 2u, W, H, 0, 800, 200,
                                                       64.0f, 1023.0f, 0, wb, 4.0f, 1.8f, false, fo, NULL);
            }
            assert(orc < 0);
            oom_rejected++;
            cam3ad_stock_opencl_set_mem_limit(0u);
            free(f0); free(f1); free(fo);
            goto check_invariants;
        }
        case 13: /* Extreme NaN/Inf/negative float sanitization */
            req.wb_r      = bad_floats[(r >> 4) % 6u];
            req.wb_g      = bad_floats[(r >> 8) % 6u];
            req.wb_b      = bad_floats[(r >> 12) % 6u];
            req.hdr_gain  = bad_floats[(r >> 16) % 6u];
            req.adrc_gain = bad_floats[(r >> 20) % 6u];
            req.slots[0].sensor_gain  = bad_floats[(r >> 24) % 6u];
            req.slots[0].digital_gain = bad_floats[(r >> 28) % 6u];
            must_reject = false;
            break;
        default: /* Route out-of-range + SHM size zero */
            req.route = 99u;
            pass_shm_sz = 0u;
            break;
        }

        memset(&resp, 0, sizeof(resp));
        int rc = cam3ad_m3_m4_execute_multiframe(&ops, &req, mf_shm, pass_shm_sz,
                                                 out_raw10, pass_out_cap, &resp);
        cam3ad_stock_opencl_set_mem_limit(0u);
        if (must_reject) {
            assert(rc < 0 && resp.status < 0);
            rejected++;
        } else if (rc == 0) {
            assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
            sanitized_ok++;
        } else {
            rejected++;
        }

    check_invariants:
        assert(cam3ad_ocl_job_pool_active_workers() == 0u);
        assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
        cam3ad_stock_opencl_stats_t st;
        cam3ad_stock_opencl_get_stats(&st);
        assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);
    }

    /* Post-storm clean recovery shot proves zero poisoned global state */
    {
        cam3ad_m3_mf_req_t ok_req;
        memset(&ok_req, 0, sizeof(ok_req));
        ok_req.frame_id = 9999u;
        ok_req.camera_id = 0u;
        ok_req.route = CAM3AD_M3_ROUTE_STAGE3_DGHDR;
        ok_req.width = W; ok_req.height = H; ok_req.stride = stride;
        ok_req.bayer = 0u; ok_req.black_level = 64u; ok_req.white_level = 1023u;
        ok_req.num_normal = 3u; ok_req.num_short = 2u;
        ok_req.total_shm_bytes = (uint32_t)shm_bytes;
        ok_req.flags = CAM3AD_M3_MF_F_SKIP_M4_ISP | CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
        ok_req.wb_r = 1.85f; ok_req.wb_g = 1.0f; ok_req.wb_b = 1.55f;
        ok_req.hdr_gain = 4.0f; ok_req.adrc_gain = 1.6f;
        for (uint32_t i = 0u; i < 5u; i++) {
            ok_req.slots[i].shm_offset  = (i < 3u ? i : (3u + i)) * slot_bytes;
            ok_req.slots[i].byte_length = slot_bytes;
            ok_req.slots[i].sensor_gain = (i < 3u) ? 4.0f : 1.0f;
            ok_req.slots[i].digital_gain = 1.0f;
            ok_req.slots[i].iso = (i < 3u) ? 800 : 200;
            ok_req.slots[i].is_short = (i < 3u) ? 0u : 1u;
        }
        memset(&resp, 0, sizeof(resp));
        int rc = cam3ad_m3_m4_execute_multiframe(&ops, &ok_req, mf_shm, shm_bytes,
                                                 out_raw10, slot_bytes, &resp);
        assert(rc == 0 && resp.status == 0 && (resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
        assert(cam3ad_ocl_job_pool_active_workers() == 0u && cam3ad_ocl_svm_cache_bytes() == 0ULL);
    }
    free(out_raw10);
    free(mf_shm);

    /* ---- Part B: Real AF_UNIX --diag-json Closed-Loop CLI Probe (Offline / Online / Malformed) ---- */
    char sock_off[256], sock_on[256], sock_bad[256];
    char jpath_off[256], jpath_on[256], jpath_bad[256];
    snprintf(sock_off,  sizeof(sock_off),  "%s/offline.sock",    out_dir);
    snprintf(sock_on,   sizeof(sock_on),   "%s/online.sock",     out_dir);
    snprintf(sock_bad,  sizeof(sock_bad),  "%s/malformed.sock",  out_dir);
    snprintf(jpath_off, sizeof(jpath_off), "%s/g4h_offline.json",   out_dir);
    snprintf(jpath_on,  sizeof(jpath_on),  "%s/g4h_online.json",    out_dir);
    snprintf(jpath_bad, sizeof(jpath_bad), "%s/g4h_malformed.json", out_dir);

    char jbuf[4096];
    /* Mode 1: Offline (no socket + 4/6 stock libs) */
    unlink(sock_off);
    assert(cam3ad_m3_probe_diag_json(libs4_dir, sock_off, jbuf, sizeof(jbuf)) > 0);
    g4h_write_file(jpath_off, jbuf);

    /* Mode 2: Online live AF_UNIX mock daemon serving real OP_PING + OP_M3_STATUS + 6/6 libs */
    int lfd_on = g4h_bind_unix(sock_on);
    assert(lfd_on >= 0);
    g4h_srv_arg_t srv_on = { lfd_on, false, 0 };
    pthread_t th_on;
    assert(pthread_create(&th_on, NULL, g4h_unix_srv_thread, &srv_on) == 0);
    assert(cam3ad_m3_probe_diag_json(libs6_dir, sock_on, jbuf, sizeof(jbuf)) > 0);
    assert(pthread_join(th_on, NULL) == 0);
    close(lfd_on);
    unlink(sock_on);
    assert(srv_on.served == 2);
    g4h_write_file(jpath_on, jbuf);

    /* Mode 3: Malformed / bad-magic + immediate-EOF server (fail-closed readonly JSON!) */
    int lfd_bad = g4h_bind_unix(sock_bad);
    assert(lfd_bad >= 0);
    g4h_srv_arg_t srv_bad = { lfd_bad, true, 0 };
    pthread_t th_bad;
    assert(pthread_create(&th_bad, NULL, g4h_unix_srv_thread, &srv_bad) == 0);
    assert(cam3ad_m3_probe_diag_json(libs6_dir, sock_bad, jbuf, sizeof(jbuf)) > 0);
    assert(pthread_join(th_bad, NULL) == 0);
    close(lfd_bad);
    unlink(sock_bad);
    g4h_write_file(jpath_bad, jbuf);

    assert(cam3ad_ocl_job_pool_active_workers() == 0u && cam3ad_ocl_svm_cache_bytes() == 0ULL);
    printf("GATE4H_WAVE10_SHM_FUZZ_AFUNIX_DIAG_PASS fuzz=1500 rejected=%u oom=%u sanitized_ok=%u afunix_modes=3\n",
           rejected, oom_rejected, sanitized_ok);
    return 0;
}
'''


def gate4h_wave10_malformed_shm_fuzz_and_afunix_diag_cli(repo: pathlib.Path, cc: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    # Also verify cam3ad_m3_probe_diag_json stays strictly readonly
    fus_txt = (cam3ad / "cam3ad_m3_m4_fusion.c").read_text(encoding="utf-8")
    m_probe = re.search(r"int\s+cam3ad_m3_probe_diag_json\b(.*?)\nint\s+cam3ad_m3_format_ping_line", fus_txt, re.S)
    assert m_probe is not None, "cam3ad_m3_probe_diag_json not found"
    probe_body = re.sub(r"/\*.*?\*/", "", m_probe.group(1), flags=re.S)
    probe_body = re.sub(r"//[^\n]*", "", probe_body)
    for forbidden in ("/dev/redwood", "O_RDWR", "O_WRONLY", "O_CREAT", "unlink(", "chmod(", "memorystatus_control"):
        assert forbidden not in probe_body, f"cam3ad_m3_probe_diag_json must stay strictly readonly (found {forbidden!r})"

    with tempfile.TemporaryDirectory(prefix="m3f_g4h_") as td:
        tdp = pathlib.Path(td)
        libs4 = tdp / "libs4"
        libs6 = tdp / "libs6"
        libs4.mkdir()
        libs6.mkdir()
        probe_names = [
            "libcamxcoreutils.so",
            "com.qti.stats.awb.so",
            "com.qti.stats.aec.so",
            "com.qti.stats.pdlib.so",
            "libmfnr_network.so",
            "libdehaze_nvx.so",
        ]
        for nm in probe_names[:4]:
            (libs4 / nm).write_bytes(b"\x7fELF")
        for nm in probe_names:
            (libs6 / nm).write_bytes(b"\x7fELF")

        src = tdp / "g4h.c"
        src.write_text(GATE4H_HARNESS_C, encoding="utf-8", newline="\n")
        compilers = find_host_compilers(cc)
        tc_names: list[str] = []
        last_line = ""
        for idx, (label, tc) in enumerate(compilers):
            exe = tdp / f"g4h_asan_{idx}"
            out_sub = tdp / f"out_{idx}"
            out_sub.mkdir()
            subprocess.run([
                tc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src),
                str(cam3ad / "cam3ad_m3_m4_fusion.c"),
                str(cam3ad / "cam3ad_stock_opencl_shim.c"),
                str(cam3ad / "cam3ad_mfnr_network.c"),
                str(cam3ad / "bionic_elf.c"),
                str(cam3ad / "bionic_shims.c"),
                "-lm", "-lz", "-lpthread", "-o", str(exe),
            ], check=True, timeout=180)
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            res = subprocess.run([str(exe), str(out_sub), str(libs4), str(libs6)],
                                 env=env, check=False, capture_output=True, text=True, timeout=120)
            assert res.returncode == 0 and "GATE4H_WAVE10_SHM_FUZZ_AFUNIX_DIAG_PASS" in res.stdout, (
                f"[{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )

            d_off = json.loads((out_sub / "g4h_offline.json").read_text(encoding="utf-8"))
            d_on  = json.loads((out_sub / "g4h_online.json").read_text(encoding="utf-8"))
            d_bad = json.loads((out_sub / "g4h_malformed.json").read_text(encoding="utf-8"))

            for obj in (d_off, d_on, d_bad):
                assert obj["schema"] == "nx789j.cam3ad.diag.v1"
                assert obj["readonly"] is True
                assert obj["status"] == 0
                assert obj["resident_threads"] == 0
                assert obj["svm_cache_bytes"] == 0
                assert obj["ocl_kernels"] == 32
                assert obj["m3_ready"] is True and obj["m4_ready"] is True

            assert d_off["stock_libs_present"] == 4 and d_off["stock_libs_checked"] == 6
            assert d_off["daemon_ping_ok"] is False and d_off["daemon_m3_status_ok"] is False and d_off["daemon_status"] == -1

            assert d_on["stock_libs_present"] == 6 and d_on["stock_libs_checked"] == 6
            assert d_on["daemon_ping_ok"] is True and d_on["daemon_m3_status_ok"] is True
            assert d_on["daemon_status"] == 0 and d_on["daemon_libs"] == 1 and d_on["daemon_sessions"] == 3
            assert d_on["daemon_f3a"] == 1337 and d_on["daemon_fpd"] == 256
            assert d_on["daemon_mfnr_ready"] == 1 and d_on["daemon_hdr_ready"] == 1 and d_on["daemon_udc_ready"] == 1
            assert d_on["daemon_cur_rss_kb"] == 51200 and d_on["daemon_svm_live_kb"] == 0 and d_on["daemon_mf_shots"] == 19

            assert d_bad["stock_libs_present"] == 6
            assert d_bad["daemon_ping_ok"] is False and d_bad["daemon_m3_status_ok"] is False and d_bad["daemon_status"] == -1

            vcl_path = repo / "scripts/cam_eval/verify_cam_live.py"
            if vcl_path.is_file():
                import importlib.util
                spec = importlib.util.spec_from_file_location(f"_vcl_g4h_{idx}", str(vcl_path))
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    if hasattr(mod, "parse_cam3ad_diag_json"):
                        for jname in ("g4h_offline.json", "g4h_online.json", "g4h_malformed.json"):
                            jp = mod.parse_cam3ad_diag_json((out_sub / jname).read_text(encoding="utf-8"))
                            assert jp["valid_json"] is True and jp["status"] == 0 and jp["resident_threads"] == 0

            last_line = [ln.strip() for ln in res.stdout.splitlines() if "GATE4H_WAVE10_SHM_FUZZ_AFUNIX_DIAG_PASS" in ln][0]
            tc_names.append(label)
        print(f"  [PASS] Gate 4H Dual-Compiler ({'+'.join(tc_names)}) Strict ASan+LSan+UBSan Malformed-SHM/OOM Fuzz + Real AF_UNIX --diag-json: {last_line}")


GATE4I_TSAN_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_stock_opencl_shim.h"

#define G4I_CAM3AD_MAGIC   0x43334144u
#define G4I_CAM3AD_VERSION 1u
#define G4I_CAM3AD_OP_PING 1u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t payload_bytes;
} g4i_wire_hdr_t;

typedef struct {
    int32_t  status;
    uint32_t libs_loaded;
    uint32_t awb_ready;
    uint32_t aec_ready;
    uint32_t pdlib_ready;
    uint32_t sessions;
    uint64_t frames_3a;
    uint64_t frames_pd;
} g4i_wire_ping_t;

typedef void *(*g4i_clSVMAlloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void  (*g4i_clSVMFree_fn)(void *, void *);
typedef void *(*g4i_clCreateBuffer_fn)(void *, uint64_t, size_t, void *, int32_t *);
typedef int32_t (*g4i_clReleaseMemObject_fn)(void *);

static g4i_clSVMAlloc_fn         g_fn_svm_alloc;
static g4i_clSVMFree_fn          g_fn_svm_free;
static g4i_clCreateBuffer_fn     g_fn_buf_create;
static g4i_clReleaseMemObject_fn g_fn_buf_release;

static int g_srv_stop = 0;
static int g_srv_lfd = -1;
static char g_sock_on[256];
static char g_sock_off[256];
static char g_libs_dir[256];

static uint64_t g4i_rng(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static int g4i_write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0u) {
#ifdef MSG_NOSIGNAL
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
#else
        ssize_t w = write(fd, p, n);
#endif
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int g4i_read_all(int fd, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    while (n > 0u) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

static int g4i_bind_unix(const char *path)
{
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(sa.sun_path)) { close(fd); return -1; }
    memcpy(sa.sun_path, path, plen + 1u);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *g4i_unix_server(void *arg)
{
    uint64_t *served_out = (uint64_t *)arg;
    uint64_t served = 0ULL;
    for (;;) {
        int cfd = accept(g_srv_lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (__atomic_load_n(&g_srv_stop, __ATOMIC_ACQUIRE) != 0) {
            close(cfd);
            break;
        }
        g4i_wire_hdr_t req;
        if (g4i_read_all(cfd, &req, sizeof(req)) == 0 &&
            req.magic == G4I_CAM3AD_MAGIC && req.version == G4I_CAM3AD_VERSION) {
            if (req.op == G4I_CAM3AD_OP_PING) {
                g4i_wire_hdr_t rh = { G4I_CAM3AD_MAGIC, G4I_CAM3AD_VERSION, G4I_CAM3AD_OP_PING, (uint32_t)sizeof(g4i_wire_ping_t) };
                g4i_wire_ping_t rp;
                memset(&rp, 0, sizeof(rp));
                rp.status = 0; rp.libs_loaded = 1u; rp.awb_ready = 1u; rp.aec_ready = 1u;
                rp.pdlib_ready = 1u; rp.sessions = 2u; rp.frames_3a = 900u; rp.frames_pd = 128u;
                (void)g4i_write_all(cfd, &rh, sizeof(rh));
                (void)g4i_write_all(cfd, &rp, sizeof(rp));
                served++;
            } else if (req.op == CAM3AD_OP_M3_STATUS) {
                g4i_wire_hdr_t rh = { G4I_CAM3AD_MAGIC, G4I_CAM3AD_VERSION, CAM3AD_OP_M3_STATUS, (uint32_t)sizeof(cam3ad_m3_status_resp_t) };
                cam3ad_m3_status_resp_t st;
                memset(&st, 0, sizeof(st));
                st.status = 0; st.mfnr_ready = 1u; st.hdr_ready = 1u; st.udc_ready = 1u;
                st.cur_rss_kb = 42000u; st.svm_live_kb = 0u; st.mf_shots_served = 24u;
                (void)g4i_write_all(cfd, &rh, sizeof(rh));
                (void)g4i_write_all(cfd, &st, sizeof(st));
                served++;
            }
        }
        close(cfd);
    }
    *served_out = served;
    return NULL;
}

typedef struct {
    uint64_t sum[8];
} g4i_par_ctx_t;

static void g4i_par_fn(int b, int e, int tid, void *vctx)
{
    g4i_par_ctx_t *c = (g4i_par_ctx_t *)vctx;
    uint64_t acc = 0ULL;
    for (int i = b; i < e; i++) acc += (uint64_t)(i * 3 + 1);
    if (tid >= 0 && tid < 8) c->sum[tid] += acc;
}

typedef struct {
    int      role;
    int      ops;
    uint64_t done;
} g4i_worker_arg_t;

static void *g4i_worker(void *varg)
{
    g4i_worker_arg_t *wa = (g4i_worker_arg_t *)varg;
    uint64_t rng = 0x51a70001ULL ^ ((uint64_t)(wa->role + 1) * 0x9e3779b97f4a7c15ULL);
    uint64_t done = 0ULL;

    if (wa->role == 0) {
        /* T0: Job-pool lifecycle + parallel_for + SVM slab reuse + hot mem_limit transitions */
        void *svms[8] = { 0 };
        bool in_scope = false;
        for (int i = 0; i < wa->ops; i++) {
            uint64_t r = g4i_rng(&rng);
            unsigned act = (unsigned)(r & 7u);
            if (act == 0u) {
                if (!in_scope) { cam3ad_ocl_job_scope_begin(); in_scope = true; }
                else           { cam3ad_ocl_job_scope_end();   in_scope = false; }
            } else if (act == 1u) {
                g4i_par_ctx_t pctx;
                memset(&pctx, 0, sizeof(pctx));
                cam3ad_ocl_parallel_for_tid(256, 32, g4i_par_fn, &pctx);
            } else if (act == 2u) {
                const size_t caps[4] = { 0u, 256u * 1024u, 2u * 1024u * 1024u, 16u * 1024u * 1024u };
                cam3ad_stock_opencl_set_mem_limit(caps[(r >> 4) & 3u]);
            } else {
                unsigned sl = (unsigned)((r >> 8) & 7u);
                if (svms[sl] != NULL) {
                    g_fn_svm_free(NULL, svms[sl]);
                    svms[sl] = NULL;
                } else {
                    const size_t szs[4] = { 4096u, 65536u, 131072u, 262144u };
                    svms[sl] = g_fn_svm_alloc(NULL, 0ULL, szs[(r >> 12) & 3u], 64u);
                }
            }
            done++;
        }
        for (int k = 0; k < 8; k++) if (svms[k] != NULL) g_fn_svm_free(NULL, svms[k]);
        if (in_scope) cam3ad_ocl_job_scope_end();
        cam3ad_stock_opencl_set_mem_limit(0u);
    } else if (wa->role == 1) {
        /* T1: Concurrent clCreateBuffer/Release + get_stats + reset_stats + telemetry reads */
        void *bufs[8] = { 0 };
        for (int i = 0; i < wa->ops; i++) {
            uint64_t r = g4i_rng(&rng);
            unsigned act = (unsigned)(r & 7u);
            if (act < 4u) {
                unsigned sl = (unsigned)((r >> 4) & 7u);
                if (bufs[sl] != NULL) {
                    (void)g_fn_buf_release(bufs[sl]);
                    bufs[sl] = NULL;
                } else {
                    int32_t err = 0;
                    bufs[sl] = g_fn_buf_create(NULL, 0ULL, 4096u + ((r >> 8) & 8191u), NULL, &err);
                }
            } else if (act == 4u) {
                cam3ad_stock_opencl_stats_t st;
                cam3ad_stock_opencl_get_stats(&st);
                (void)st.svm_live_bytes;
            } else if (act == 5u) {
                cam3ad_stock_opencl_reset_stats();
            } else if (act == 6u) {
                (void)cam3ad_ocl_job_pool_active_workers();
            } else {
                (void)cam3ad_ocl_svm_cache_bytes();
            }
            done++;
        }
        for (int k = 0; k < 8; k++) if (bufs[k] != NULL) (void)g_fn_buf_release(bufs[k]);
    } else if (wa->role == 2) {
        /* T2: Concurrent real AF_UNIX online --diag-json probes + format_diag_json */
        char jbuf[4096];
        for (int i = 0; i < wa->ops; i++) {
            if ((i & 31) == 0) {
                int n = cam3ad_m3_probe_diag_json(g_libs_dir, g_sock_on, jbuf, sizeof(jbuf));
                assert(n > 0 && strstr(jbuf, "\"daemon_ping_ok\": true") != NULL);
            } else {
                cam3ad_m3_diag_snapshot_t snap;
                memset(&snap, 0, sizeof(snap));
                snap.m3_ready = true; snap.m4_ready = true;
                snap.lib_dir = g_libs_dir; snap.ipc_sock = g_sock_on;
                snap.stock_libs_present = 6u; snap.stock_libs_checked = 6u;
                int n = cam3ad_m3_format_diag_json(&snap, jbuf, sizeof(jbuf));
                assert(n > 0 && strstr(jbuf, "nx789j.cam3ad.diag.v1") != NULL);
            }
            done++;
        }
    } else {
        /* T3: Concurrent offline --diag-json probes + ping line formatting + job_pool queries */
        char jbuf[4096];
        char pbuf[512];
        for (int i = 0; i < wa->ops; i++) {
            if ((i & 31) == 0) {
                int n = cam3ad_m3_probe_diag_json(g_libs_dir, g_sock_off, jbuf, sizeof(jbuf));
                assert(n > 0 && strstr(jbuf, "\"daemon_ping_ok\": false") != NULL);
            } else {
                int n = cam3ad_m3_format_ping_line(0, 1u, 1u, 1u, 1u, 2u, 100ULL + (uint64_t)i, 20ULL, pbuf, sizeof(pbuf));
                assert(n > 0 && strncmp(pbuf, "CAM3AD_PING_OK ", 15u) == 0);
            }
            done++;
        }
    }
    wa->done = done;
    return NULL;
}

int main(int argc, char **argv)
{
    assert(argc >= 3);
    signal(SIGPIPE, SIG_IGN);
    snprintf(g_sock_on,  sizeof(g_sock_on),  "%s/g4i_online.sock",  argv[1]);
    snprintf(g_sock_off, sizeof(g_sock_off), "%s/g4i_offline.sock", argv[1]);
    snprintf(g_libs_dir, sizeof(g_libs_dir), "%s", argv[2]);
    unlink(g_sock_off);

    g_fn_svm_alloc   = (g4i_clSVMAlloc_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
    g_fn_svm_free    = (g4i_clSVMFree_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
    g_fn_buf_create  = (g4i_clCreateBuffer_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clCreateBuffer");
    g_fn_buf_release = (g4i_clReleaseMemObject_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clReleaseMemObject");
    assert(g_fn_svm_alloc && g_fn_svm_free && g_fn_buf_create && g_fn_buf_release);

    g_srv_lfd = g4i_bind_unix(g_sock_on);
    assert(g_srv_lfd >= 0);
    uint64_t srv_served = 0ULL;
    pthread_t th_srv;
    assert(pthread_create(&th_srv, NULL, g4i_unix_server, &srv_served) == 0);

    const int ops_per_t = 6250; /* 4 threads x 6250 = 25,000 concurrent TSan ops per toolchain */
    g4i_worker_arg_t args[4];
    pthread_t th[4];
    for (int t = 0; t < 4; t++) {
        args[t].role = t;
        args[t].ops  = ops_per_t;
        args[t].done = 0ULL;
        assert(pthread_create(&th[t], NULL, g4i_worker, &args[t]) == 0);
    }
    uint64_t total_ops = 0ULL;
    for (int t = 0; t < 4; t++) {
        assert(pthread_join(th[t], NULL) == 0);
        total_ops += args[t].done;
    }

    /* Cleanly wake and stop mock AF_UNIX server thread */
    __atomic_store_n(&g_srv_stop, 1, __ATOMIC_RELEASE);
    int wfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (wfd >= 0) {
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        size_t plen = strlen(g_sock_on);
        if (plen < sizeof(sa.sun_path)) {
            memcpy(sa.sun_path, g_sock_on, plen + 1u);
            (void)connect(wfd, (struct sockaddr *)&sa, sizeof(sa));
        }
        close(wfd);
    }
    assert(pthread_join(th_srv, NULL) == 0);
    close(g_srv_lfd);
    unlink(g_sock_on);

    cam3ad_stock_opencl_stats_t st;
    cam3ad_stock_opencl_get_stats(&st);
    assert(st.svm_live_bytes == 0ULL && st.buf_live_bytes == 0ULL);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u && cam3ad_ocl_svm_cache_bytes() == 0ULL);
    assert(total_ops == 25000ULL && srv_served >= 300ULL);
    printf("GATE4I_WAVE11_4T_TSAN_ZERO_RACE_PASS ops=%llu afunix_served=%llu live_svm=0 live_buf=0 res_thr=0\n",
           (unsigned long long)total_ops, (unsigned long long)srv_served);
    return 0;
}
'''


def gate4i_wave11_dual_compiler_4t_tsan(repo: pathlib.Path, cc: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"
    compilers = find_host_compilers(cc)
    assert len(compilers) >= 1

    with tempfile.TemporaryDirectory(prefix="m3f_g4i_tsan_") as td:
        tdp = pathlib.Path(td)
        libs6 = tdp / "libs6"
        libs6.mkdir()
        for nm in ("libcamxcoreutils.so", "com.qti.stats.awb.so", "com.qti.stats.aec.so",
                   "com.qti.stats.pdlib.so", "libmfnr_network.so", "libdehaze_nvx.so"):
            (libs6 / nm).write_bytes(b"\x7fELF")
        src = tdp / "g4i_tsan.c"
        src.write_text(GATE4I_TSAN_HARNESS_C, encoding="utf-8", newline="\n")

        tc_names: list[str] = []
        last_line = ""
        for idx, (label, tc) in enumerate(compilers):
            exe = tdp / f"g4i_tsan_{idx}"
            out_sub = tdp / f"run_{idx}"
            out_sub.mkdir()
            subprocess.run([
                tc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src),
                str(cam3ad / "cam3ad_m3_m4_fusion.c"),
                str(cam3ad / "cam3ad_stock_opencl_shim.c"),
                str(cam3ad / "cam3ad_mfnr_network.c"),
                str(cam3ad / "bionic_elf.c"),
                str(cam3ad / "bionic_shims.c"),
                "-lm", "-lz", "-lpthread", "-o", str(exe),
            ], check=True, timeout=180)
            env = os.environ.copy()
            env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            cmd = wrap_setarch_r([str(exe), str(out_sub), str(libs6)])
            res = subprocess.run(cmd, env=env, check=False, capture_output=True, text=True, timeout=120)
            assert res.returncode == 0 and "GATE4I_WAVE11_4T_TSAN_ZERO_RACE_PASS" in res.stdout, (
                f"[{label} TSan] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
            last_line = [ln.strip() for ln in res.stdout.splitlines() if "GATE4I_WAVE11_4T_TSAN_ZERO_RACE_PASS" in ln][0]
            tc_names.append(label)
        print(f"  [PASS] Gate 4I Wave 11 Dual-Compiler ({'+'.join(tc_names)}) 4T ThreadSanitizer (25k x {len(tc_names)} ops, setarch -R): {last_line}")


GATE4J_TEXT_DGHDR_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_stock_opencl_shim.h"

/* Wave 12 real-device IMG_0290/IMG_0291 reproduction:
 * Dark monitor background (G~34 above bl=64) + 3 rows of crisp bold white boxed Chinese-like glyphs
 * (4px strokes, 8px inner dark holes, 12px inter-glyph dark gaps) under OV50E40 WB={2.34,1.0,1.0,1.73},
 * ADRC=3.00, ratio=4.00x. Exercises static, even/odd handheld shift, 1.2-deg wrist roll, optical PSF,
 * OV50E40 1-frame shadow exposure lag (short[0]=1.0x/0.45x, short[1]=0.25x), total lag, and local ghost. */
static void make_text_scene(uint16_t *buf, int W, int H, float exp_scale, int dx, int dy,
                            float rot_deg, bool psf, bool mov_ghost)
{
    const float bl = 64.0f;
    const float wb[4] = { 2.34f, 1.0f, 1.0f, 1.73f };
    const float rad = rot_deg * 3.14159265f / 180.0f;
    const float ca = cosf(rad), sa = sinf(rad);
    const float cx = 0.5f * (float)W, cy = 0.5f * (float)H;
    float *lmap = (float *)calloc((size_t)W * (size_t)H, sizeof(float));
    assert(lmap != NULL);
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            float rx = (float)x - cx, ry = (float)y - cy;
            int sx = (int)lrintf(ca * rx + sa * ry + cx - (float)dx);
            int sy = (int)lrintf(-sa * rx + ca * ry + cy - (float)dy);
            float lum = 0.035f;
            if (sx >= 64 && sx < W - 64 && sy >= 64 && sy < H - 64) {
                int gx = (sx - 64) % 44;
                int gy = (sy - 64) % 44;
                int row_id = (sy - 64) / 44;
                int col_id = (sx - 64) / 44;
                float lc = (row_id == 0) ? 0.35f : ((row_id == 1) ? 1.35f : 2.10f);
                if (mov_ghost && row_id == 1 && col_id == 2) {
                    gx = (sx - 64 - 10) % 44;
                    if (gx < 0) gx += 44;
                }
                if (gx < 32 && gy < 32) {
                    bool stroke = (gx < 4 || gx >= 28 || gy < 4 || gy >= 28 ||
                                   (gx >= 14 && gx < 18) || (gy >= 14 && gy < 18));
                    bool aa = !stroke && !psf && (gx < 5 || gx >= 27 || gy < 5 || gy >= 27 ||
                                                  (gx >= 13 && gx < 19) || (gy >= 13 && gy < 19));
                    if (stroke) lum = lc;
                    else if (aa) lum = 0.035f + 0.35f * (lc - 0.035f);
                }
            }
            lmap[(size_t)y * (size_t)W + (size_t)x] = lum;
        }
    }
    if (psf) {
        float *tmp = (float *)calloc((size_t)W * (size_t)H, sizeof(float));
        assert(tmp != NULL);
        const float k[5] = { 0.06f, 0.24f, 0.40f, 0.24f, 0.06f };
        for (int y = 0; y < H; y++) {
            for (int x = 2; x < W - 2; x++) {
                float s = 0.0f;
                for (int i = -2; i <= 2; i++) s += lmap[(size_t)y * (size_t)W + (size_t)(x + i)] * k[i + 2];
                tmp[(size_t)y * (size_t)W + (size_t)x] = s;
            }
        }
        for (int y = 2; y < H - 2; y++) {
            for (int x = 2; x < W - 2; x++) {
                float s = 0.0f;
                for (int i = -2; i <= 2; i++) s += tmp[(size_t)(y + i) * (size_t)W + (size_t)x] * k[i + 2];
                lmap[(size_t)y * (size_t)W + (size_t)x] = s;
            }
        }
        free(tmp);
    }
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            int ch = ((y & 1) << 1) | (x & 1);
            float v = bl + (lmap[(size_t)y * (size_t)W + (size_t)x] * exp_scale / wb[ch]) * 959.0f;
            if (v < 0.0f) v = 0.0f;
            if (v > 1023.0f) v = 1023.0f;
            buf[(size_t)y * (size_t)W + (size_t)x] = (uint16_t)lrintf(v);
        }
    }
    free(lmap);
}

typedef struct {
    double hole_r1_max, halo_r1_max, strk_r1;
    double hole_r2_max, halo_r2_max, strk_r2;
    double wb_rg_strk, wb_bg_strk;
    float  hl_rec, ghost_pct;
} text_eval_t;

static text_eval_t run_case(int W, int H, int dx0, int dy0, int dx1, int dy1,
                            float rot_deg, float es0, float es1, bool psf, bool mov_ghost)
{
    const size_t npix = (size_t)W * (size_t)H;
    uint16_t *nf[3], *sf[2];
    uint16_t *out = (uint16_t *)malloc(npix * sizeof(uint16_t));
    assert(out != NULL);
    for (int i = 0; i < 3; i++) {
        nf[i] = (uint16_t *)malloc(npix * sizeof(uint16_t));
        assert(nf[i] != NULL);
        make_text_scene(nf[i], W, H, 1.0f, 0, 0, 0.0f, psf, false);
    }
    sf[0] = (uint16_t *)malloc(npix * sizeof(uint16_t));
    sf[1] = (uint16_t *)malloc(npix * sizeof(uint16_t));
    assert(sf[0] && sf[1]);
    make_text_scene(sf[0], W, H, es0, dx0, dy0, rot_deg, psf, mov_ghost);
    make_text_scene(sf[1], W, H, es1, dx1, dy1, rot_deg, psf, false);

    const float wb[4] = { 2.34f, 1.0f, 1.0f, 1.73f };
    cam3ad_m3_raw_quality_t q;
    memset(&q, 0, sizeof(q));
    int rc = cam3ad_m3_exec_stock_ocl_hdr_raw(nf, 3u, sf, 2u, (uint32_t)W, (uint32_t)H,
                                              0, 1000, 250, 64.0f, 1023.0f, 0,
                                              wb, 4.0f, 3.0f, false, out, &q);
    assert(rc == 0);
    assert(cam3ad_ocl_job_pool_active_workers() == 0u);
    assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
    cam3ad_stock_opencl_stats_t os;
    cam3ad_stock_opencl_get_stats(&os);
    assert(os.svm_live_bytes == 0ULL && os.buf_live_bytes == 0ULL);

    text_eval_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.hl_rec = q.hl_recovered_pct;
    ev.ghost_pct = q.ghost_rejected_pct;
    double sr1 = 0.0, sr2 = 0.0, wb_r = 0.0, wb_g = 0.0, wb_b = 0.0;
    int c1 = 0, c2 = 0, cw = 0;
    for (int y = 64; y < H - 64; y++) {
        int row_id = (y - 64) / 44;
        int gy = (y - 64) % 44;
        for (int x = 64; x < W - 64; x++) {
            int gx = (x - 64) % 44;
            bool is_g = (((y & 1) == 0 && (x & 1) == 1) || ((y & 1) == 1 && (x & 1) == 0));
            if (is_g) {
                double v = (double)out[(size_t)y * (size_t)W + (size_t)x] - 64.0;
                bool in_hole = (gx >= 7 && gx < 11 && gy >= 7 && gy < 11);
                bool in_strk = (gx >= 1 && gx < 3 && gy >= 6 && gy < 12);
                bool in_halo = (gx >= 35 && gx < 39 && gy >= 8 && gy < 24);
                if (row_id == 1) {
                    if (in_hole && v > ev.hole_r1_max) ev.hole_r1_max = v;
                    if (in_halo && v > ev.halo_r1_max) ev.halo_r1_max = v;
                    if (in_strk) { sr1 += v; c1++; }
                } else if (row_id == 2) {
                    if (in_hole && v > ev.hole_r2_max) ev.hole_r2_max = v;
                    if (in_halo && v > ev.halo_r2_max) ev.halo_r2_max = v;
                    if (in_strk) { sr2 += v; c2++; }
                }
            }
            if ((y & 1) == 0 && (x & 1) == 0 && row_id == 1 && gx >= 14 && gx < 17 && gy >= 6 && gy < 12) {
                double r = (double)out[(size_t)y * (size_t)W + (size_t)x] - 64.0;
                double g = 0.5 * ((double)out[(size_t)y * (size_t)W + (size_t)(x + 1)] +
                                  (double)out[(size_t)(y + 1) * (size_t)W + (size_t)x]) - 64.0;
                double b = (double)out[(size_t)(y + 1) * (size_t)W + (size_t)(x + 1)] - 64.0;
                wb_r += r * 2.34; wb_g += g; wb_b += b * 1.73; cw++;
            }
        }
    }
    ev.strk_r1 = (c1 > 0) ? (sr1 / (double)c1) : 0.0;
    ev.strk_r2 = (c2 > 0) ? (sr2 / (double)c2) : 0.0;
    ev.wb_rg_strk = (cw > 0 && wb_g > 1.0) ? (wb_r / wb_g) : 0.0;
    ev.wb_bg_strk = (cw > 0 && wb_g > 1.0) ? (wb_b / wb_g) : 0.0;

    for (int i = 0; i < 3; i++) free(nf[i]);
    free(sf[0]); free(sf[1]); free(out);
    return ev;
}

int main(void)
{
    /* 1. Static 0px baseline */
    text_eval_t a = run_case(384, 256, 0, 0, 0, 0, 0.0f, 0.25f, 0.25f, false, false);
    assert(a.hole_r1_max < 80.0 && a.halo_r1_max < 80.0 && a.hole_r2_max < 80.0 && a.halo_r2_max < 80.0);
    assert(a.strk_r2 > a.strk_r1 + 30.0 && a.hl_rec >= 99.0f);

    /* 2. Handheld even shift (+8,+4): previously exploded to hole=442, halo=331! */
    text_eval_t b2 = run_case(384, 256, 8, 4, 8, 4, 0.0f, 0.25f, 0.25f, false, false);
    assert(b2.hole_r1_max < 80.0 && b2.halo_r1_max < 80.0 && b2.hole_r2_max < 80.0 && b2.halo_r2_max < 80.0);
    assert(b2.strk_r2 > b2.strk_r1 + 25.0 && b2.hl_rec >= 99.0f);

    /* 3. Handheld ODD shift (+5,+3) + optical PSF: must preserve Bayer CFA WB neutrality & sharp dark holes */
    text_eval_t b3 = run_case(384, 256, 5, 3, 7, 5, 0.0f, 0.25f, 0.25f, true, false);
    assert(b3.hole_r1_max < 95.0 && b3.halo_r1_max < 95.0 && b3.hole_r2_max < 95.0 && b3.halo_r2_max < 95.0);
    assert(fabs(b3.wb_rg_strk - 1.0) < 0.10 && fabs(b3.wb_bg_strk - 1.0) < 0.10);

    /* 4. OV50E40 1-frame shadow lag (s0=1.00x shifted 6,2 + s1=0.25x shifted 8,2): previously hole=641 == stroke 643! */
    text_eval_t e = run_case(384, 256, 6, 2, 8, 2, 0.0f, 1.00f, 0.25f, false, false);
    assert(e.hole_r1_max < 80.0 && e.halo_r1_max < 80.0 && e.hole_r2_max < 80.0 && e.halo_r2_max < 80.0);
    assert(e.strk_r2 > e.strk_r1 + 25.0 && e.hl_rec >= 99.0f);

    /* 5. OV50E40 partial gain lag (s0=0.45x + s1=0.25x): promotes s1 cleanly */
    text_eval_t c = run_case(384, 256, 4, 2, 6, 2, 0.0f, 0.45f, 0.25f, true, false);
    assert(c.hole_r1_max < 95.0 && c.halo_r1_max < 95.0 && c.hole_r2_max < 95.0 && c.halo_r2_max < 95.0);

    /* 6. Total bracket failure fallback (BOTH s0=s1=1.00x): zero white-block blowout */
    text_eval_t f = run_case(384, 256, 6, 2, 8, 2, 0.0f, 1.00f, 1.00f, false, false);
    assert(f.hole_r1_max < 85.0 && f.halo_r1_max < 85.0 && f.hole_r2_max < 85.0 && f.halo_r2_max < 85.0);

    /* 7. Local moving bright glyph ghost (+10px local motion): real ghost_rejected_pct > 0, zero ghost stamp */
    text_eval_t g = run_case(384, 256, 0, 0, 0, 0, 0.0f, 0.25f, 0.25f, false, true);
    assert(g.ghost_pct > 0.05f);
    assert(g.hole_r1_max < 80.0 && g.halo_r1_max < 80.0 && g.hole_r2_max < 80.0 && g.halo_r2_max < 80.0);

    /* 8. Handheld 6px,4px + 1.2deg wrist roll (640x480 optical PSF): 6-DOF affine lock */
    text_eval_t h = run_case(640, 480, 6, 4, 8, 6, 1.2f, 0.25f, 0.25f, true, false);
    assert(h.hole_r1_max < 95.0 && h.halo_r1_max < 95.0 && h.hole_r2_max < 95.0 && h.halo_r2_max < 95.0);

    printf("GATE4J_WAVE12_TEXT_DGHDR_PASS b2_hole=%.0f b3_wb=(%.2f,%.2f) lag_e_hole=%.0f "
           "lag_e_strk=(%.0f,%.0f) mov_gh=%.2f%% roll_hole=%.0f\n",
           b2.hole_r2_max, b3.wb_rg_strk, b3.wb_bg_strk, e.hole_r2_max,
           e.strk_r1, e.strk_r2, g.ghost_pct, h.hole_r2_max);
    return 0;
}
'''


def gate4j_wave12_high_contrast_text_deghost_hdr(repo: pathlib.Path, cc: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"
    compilers = find_host_compilers(cc)
    assert len(compilers) >= 1

    with tempfile.TemporaryDirectory(prefix="m3f_g4j_text_") as td:
        tdp = pathlib.Path(td)
        src = tdp / "g4j_text.c"
        src.write_text(GATE4J_TEXT_DGHDR_HARNESS_C, encoding="utf-8", newline="\n")
        tc_names: list[str] = []
        last_line = ""
        for idx, (label, tc) in enumerate(compilers):
            exe = tdp / f"g4j_text_{idx}"
            subprocess.run([
                tc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src),
                str(cam3ad / "cam3ad_m3_m4_fusion.c"),
                str(cam3ad / "cam3ad_stock_opencl_shim.c"),
                str(cam3ad / "cam3ad_mfnr_network.c"),
                str(cam3ad / "bionic_elf.c"),
                str(cam3ad / "bionic_shims.c"),
                "-lm", "-lz", "-lpthread", "-o", str(exe),
            ], check=True, timeout=180)
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            res = subprocess.run([str(exe)], env=env, check=False, capture_output=True, text=True, timeout=120)
            assert res.returncode == 0 and "GATE4J_WAVE12_TEXT_DGHDR_PASS" in res.stdout, (
                f"[{label} Gate 4J] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
            last_line = [ln.strip() for ln in res.stdout.splitlines() if "GATE4J_WAVE12_TEXT_DGHDR_PASS" in ln][0]
            tc_names.append(label)
        print(f"  [PASS] Gate 4J Wave 12 Dual-Compiler ({'+'.join(tc_names)}) High-Contrast White-Text DeghostHDR 8-Scenario Regression: {last_line}")


GATE4K_STOCK_SO_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "bionic_elf.h"
#include "bionic_shims.h"
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

typedef struct {
    int  init_calls;
    int  init_modes[8];
    int  release_calls;
    int  release_modes[8];
    int  stage1_calls;
    int  stage2_calls;
    int  raw_hdr10_calls;
    int  deghost_hdr10_calls;
    int  single_hdr_calls;
    int  last_mode_id;
    int  last_camera_id;
    int  last_num_frames;
    bool last_is_night_hdr;
    float last_hdr_gain;
    float last_adrc_gain;
    bool last_ccm_nonnull;
    bool last_ccm_is_identity;
    bool fail_create_dn;
} g4k_mock_state_t;

static g4k_mock_state_t g_m;

static void mock_model_init(const char *xml, int32_t mode_id) {
    assert(xml != NULL && xml[0] != '\0');
    if (g_m.init_calls < 8) g_m.init_modes[g_m.init_calls] = mode_id;
    g_m.init_calls++;
}

static void mock_model_release(int32_t mode_id) {
    if (g_m.release_calls < 8) g_m.release_modes[g_m.release_calls] = mode_id;
    g_m.release_calls++;
}

static nx_mfnr_denoising_resource_t *mock_create_dn(
    int32_t mode_id, int32_t camera_id, int32_t w, int32_t h, int32_t nums,
    int32_t *iso_arr, float bl, float wl, int32_t cfa, float ndg, float dg)
{
    (void)iso_arr; (void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
    if (g_m.fail_create_dn) return NULL;
    nx_mfnr_denoising_resource_t *r = (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(*r));
    assert(r != NULL);
    r->mode_id = mode_id;
    r->camera_id = camera_id;
    r->width = w;
    r->height = h;
    r->nums = nums;
    g_m.last_mode_id = mode_id;
    g_m.last_camera_id = camera_id;
    g_m.last_num_frames = nums;
    return r;
}

static void mock_release_dn(nx_mfnr_denoising_resource_t *r) { free(r); }

static void record_ccm_check(const float *ccm) {
    g_m.last_ccm_nonnull = (ccm != NULL);
    g_m.last_ccm_is_identity = false;
    if (ccm != NULL) {
        const float id[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
        bool eq = true;
        for (int i = 0; i < 9; i++) {
            if (fabsf(ccm[i] - id[i]) > 1e-5f) eq = false;
        }
        g_m.last_ccm_is_identity = eq;
    }
}

static nx_mfnr_hdr_resource_t *mock_create_hdr(
    uint16_t *low_raw, float low_bl, float low_wl, int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t rl, int32_t rt, int32_t rr, int32_t rb,
    float *lsc, int32_t lsc_w, int32_t lsc_h, float isp_gain, float *ccm)
{
    (void)rl; (void)rt; (void)rr; (void)rb; (void)lsc; (void)lsc_w; (void)lsc_h; (void)isp_gain;
    nx_mfnr_hdr_resource_t *h = (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(*h));
    assert(h != NULL);
    h->low_raw = low_raw;
    h->low_black_level = low_bl;
    h->low_white_level = low_wl;
    h->is_night_hdr = 1u; /* mimic Stock createHDRResource hardcoded default */
    h->iso_low = iso_low;
    h->hdr_gain = hdr_gain;
    h->adrc_gain = 1.0f;
    h->wb_r = wb_r; h->wb_gr = wb_gr; h->wb_gb = wb_gb; h->wb_b = wb_b;
    h->ccm = ccm;
    record_ccm_check(ccm);
    return h;
}

static nx_mfnr_hdr_resource_t *mock_create_deghost_hdr(
    uint16_t *low_raw, uint16_t *low_raw2, float low_bl, float low_wl,
    uint8_t is_night_hdr, int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t rl, int32_t rt, int32_t rr, int32_t rb,
    float *lsc, int32_t lsc_w, int32_t lsc_h, float isp_gain, float packed_adrc, float *ccm)
{
    (void)rl; (void)rt; (void)rr; (void)rb; (void)lsc; (void)lsc_w; (void)lsc_h; (void)isp_gain;
    nx_mfnr_hdr_resource_t *h = (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(*h));
    assert(h != NULL);
    h->low_raw = low_raw;
    h->low_raw2 = low_raw2;
    h->low_black_level = low_bl;
    h->low_white_level = low_wl;
    h->is_night_hdr = is_night_hdr;
    h->iso_low = iso_low;
    h->hdr_gain = hdr_gain;
    float pb = floorf(packed_adrc / 10.0f);
    h->preview_brightness = pb;
    h->adrc_gain = packed_adrc - pb * 10.0f;
    h->wb_r = wb_r; h->wb_gr = wb_gr; h->wb_gb = wb_gb; h->wb_b = wb_b;
    h->ccm = ccm;
    record_ccm_check(ccm);
    return h;
}

static void mock_release_hdr(nx_mfnr_hdr_resource_t *h) { free(h); }

static void mock_dispatch_one_ocl_kernel(const uint16_t *in_raw, int32_t w, int32_t h) {
    typedef int32_t (*p_get_plat)(uint32_t, void **, uint32_t *);
    typedef int32_t (*p_get_dev)(void *, uint64_t, uint32_t, void **, uint32_t *);
    typedef void   *(*p_ctx)(const intptr_t *, uint32_t, void *const *,
                             void (*)(const char *, const void *, size_t, void *), void *, int32_t *);
    typedef int32_t (*p_rel)(void *);
    typedef void   *(*p_q)(void *, void *, uint64_t, int32_t *);
    typedef void   *(*p_prog)(void *, uint32_t, const char **, const size_t *, int32_t *);
    typedef int32_t (*p_bld)(void *, uint32_t, void *const *, const char *,
                             void (*)(void *, void *), void *);
    typedef void   *(*p_krn)(void *, const char *, int32_t *);
    typedef int32_t (*p_arg)(void *, uint32_t, size_t, const void *);
    typedef int32_t (*p_arg_svm)(void *, uint32_t, const void *);
    typedef int32_t (*p_enq)(void *, void *, uint32_t, const size_t *, const size_t *, const size_t *,
                             uint32_t, void *const *, void **);
    typedef void   *(*p_svma)(void *, uint64_t, size_t, uint32_t);
    typedef void    (*p_svmf)(void *, void *);

    p_get_plat gp = (p_get_plat)cam3ad_stock_opencl_lookup_sym("clGetPlatformIDs");
    p_get_dev  gd = (p_get_dev)cam3ad_stock_opencl_lookup_sym("clGetDeviceIDs");
    p_ctx      cc = (p_ctx)cam3ad_stock_opencl_lookup_sym("clCreateContext");
    p_rel      rc = (p_rel)cam3ad_stock_opencl_lookup_sym("clReleaseContext");
    p_q        cq = (p_q)cam3ad_stock_opencl_lookup_sym("clCreateCommandQueue");
    p_rel      rq = (p_rel)cam3ad_stock_opencl_lookup_sym("clReleaseCommandQueue");
    p_prog     cp = (p_prog)cam3ad_stock_opencl_lookup_sym("clCreateProgramWithSource");
    p_bld      bp = (p_bld)cam3ad_stock_opencl_lookup_sym("clBuildProgram");
    p_rel      rp = (p_rel)cam3ad_stock_opencl_lookup_sym("clReleaseProgram");
    p_krn      ck = (p_krn)cam3ad_stock_opencl_lookup_sym("clCreateKernel");
    p_rel      rk = (p_rel)cam3ad_stock_opencl_lookup_sym("clReleaseKernel");
    p_arg      sa = (p_arg)cam3ad_stock_opencl_lookup_sym("clSetKernelArg");
    p_arg_svm  ss = (p_arg_svm)cam3ad_stock_opencl_lookup_sym("clSetKernelArgSVMPointer");
    p_enq      eq = (p_enq)cam3ad_stock_opencl_lookup_sym("clEnqueueNDRangeKernel");
    p_svma     ma = (p_svma)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
    p_svmf     mf = (p_svmf)cam3ad_stock_opencl_lookup_sym("clSVMFree");

    void *plat = NULL, *dev = NULL;
    uint32_t np = 0u, nd = 0u;
    int32_t err = 0;
    assert(gp(1u, &plat, &np) == 0 && gd(plat, 4ULL, 1u, &dev, &nd) == 0);
    void *ctx = cc(NULL, 1u, &dev, NULL, NULL, &err);
    void *q = cq(ctx, dev, 0ULL, &err);
    const char *src = "/* mock */";
    size_t slen = strlen(src);
    void *prog = cp(ctx, 1u, &src, &slen, &err);
    assert(bp(prog, 1u, &dev, "", NULL, NULL) == 0);
    void *krn = ck(prog, "cal_mean_down", &err);
    assert(krn != NULL && err == 0);
    const size_t n_in = (size_t)w * (size_t)h * sizeof(uint16_t);
    const size_t n_out = (size_t)(w / 8) * (size_t)(h / 8) * 4u * sizeof(uint16_t);
    void *s_in = ma(ctx, 0u, n_in, 64u);
    void *s_out = ma(ctx, 0u, n_out, 64u);
    assert(s_in != NULL && s_out != NULL);
    memcpy(s_in, in_raw, n_in);
    float bl = 64.0f, wl = 1023.0f;
    assert(ss(krn, 0u, s_in) == 0);
    assert(sa(krn, 1u, sizeof(int32_t), &w) == 0);
    assert(sa(krn, 2u, sizeof(int32_t), &h) == 0);
    assert(sa(krn, 3u, sizeof(float), &bl) == 0);
    assert(sa(krn, 4u, sizeof(float), &wl) == 0);
    assert(ss(krn, 5u, s_out) == 0);
    size_t gs[2] = { (size_t)(w / 8), (size_t)(h / 8) };
    assert(eq(q, krn, 2u, NULL, gs, NULL, 0u, NULL, NULL) == 0);
    mf(ctx, s_out);
    mf(ctx, s_in);
    rk(krn); rp(prog); rq(q); rc(ctx);
}

static void mock_stage1(uint16_t *in_raw, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw) {
    g_m.stage1_calls++;
    const size_t n = (size_t)res->width * (size_t)res->height;
    memcpy(out_raw, in_raw, n * sizeof(uint16_t));
}

static void mock_stage2(uint16_t **frames, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw) {
    g_m.stage2_calls++;
    mock_dispatch_one_ocl_kernel(frames[0], res->width, res->height);
    const size_t n = (size_t)res->width * (size_t)res->height;
    for (size_t i = 0u; i < n; i++) {
        uint32_t acc = 0u;
        for (int f = 0; f < res->nums; f++) acc += frames[f][i];
        out_raw[i] = (uint16_t)(acc / (uint32_t)res->nums);
    }
}

static void mock_hdr_common(uint16_t **frames, nx_mfnr_denoising_resource_t *res,
                            nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw)
{
    assert(hdr != NULL && hdr->ccm != NULL);
    g_m.last_is_night_hdr = (hdr->is_night_hdr != 0u);
    g_m.last_hdr_gain = hdr->hdr_gain;
    g_m.last_adrc_gain = hdr->adrc_gain;
    mock_dispatch_one_ocl_kernel(frames[0], res->width, res->height);
    const size_t n = (size_t)res->width * (size_t)res->height;
    for (size_t i = 0u; i < n; i++) {
        /* Recover clipped pixels (>= 985) using short frame */
        out_raw[i] = (frames[0][i] >= 985u && hdr->low_raw != NULL)
            ? (uint16_t)(64u + ((hdr->low_raw[i] > 64u) ? (hdr->low_raw[i] - 64u) * 2u : 0u))
            : frames[0][i];
        if (out_raw[i] > 970u) out_raw[i] = 970u;
    }
}

static void mock_raw_hdr10(uint16_t **frames, nx_mfnr_denoising_resource_t *res,
                           nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw)
{
    g_m.raw_hdr10_calls++;
    mock_hdr_common(frames, res, hdr, out_raw);
}

static void mock_deghost_hdr10(uint16_t **frames, nx_mfnr_denoising_resource_t *res,
                               nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw)
{
    g_m.deghost_hdr10_calls++;
    assert(hdr->low_raw2 != NULL);
    mock_hdr_common(frames, res, hdr, out_raw);
}

static void mock_single_hdr(uint16_t *in_raw, nx_mfnr_denoising_resource_t *res,
                            nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw)
{
    g_m.single_hdr_calls++;
    uint16_t *arr[1] = { in_raw };
    mock_hdr_common(arr, res, hdr, out_raw);
}

static uint32_t g4k_rss_kb(void *u) { (void)u; return 96u * 1024u; }

typedef struct {
    float eff_drc;
    float eff_gain;
    int   renders;
} g4k_m4_spy_t;

static int g4k_render_m4(void *u, const cam3ad_m3_mf_req_t *req, const cam3ad_m3_m4_handoff_t *h,
                         const uint8_t *raw10, uint32_t raw_bytes, uint8_t *out, uint32_t cap,
                         uint32_t *ob, uint32_t *os, uint32_t *ofmt)
{
    (void)raw10; (void)raw_bytes; (void)out; (void)cap;
    g4k_m4_spy_t *s = (g4k_m4_spy_t *)u;
    s->eff_drc = h->eff_drc_gain;
    s->eff_gain = h->eff_sensor_gain;
    s->renders++;
    *ob = req->width * req->height * 3u / 2u;
    *os = req->width;
    *ofmt = 3u;
    return 0;
}

int main(void)
{
    /* 1. Verify bionic_mkdir / bionic_remove / bionic_rename remap /data/vendor/camera/ cleanly */
    bionic_elf_ctx_t elf;
    assert(bionic_elf_ctx_init(&elf, "/tmp") == 0);
    assert(bionic_shims_register(&elf) == 0);
    typedef int (*fn_mkdir_t)(const char *, mode_t);
    typedef int (*fn_remove_t)(const char *);
    typedef int (*fn_rename_t)(const char *, const char *);
    fn_mkdir_t  p_mkdir  = (fn_mkdir_t)(uintptr_t)bionic_elf_lookup_global(&elf, "mkdir", NULL);
    fn_remove_t p_remove = (fn_remove_t)(uintptr_t)bionic_elf_lookup_global(&elf, "remove", NULL);
    fn_rename_t p_rename = (fn_rename_t)(uintptr_t)bionic_elf_lookup_global(&elf, "rename", NULL);
    assert(p_mkdir != NULL && p_remove != NULL && p_rename != NULL);

    char d_a[128], d_b[128];
    snprintf(d_a, sizeof(d_a), "/data/vendor/camera/g4k_dir_%d", (int)getpid());
    snprintf(d_b, sizeof(d_b), "/data/vendor/camera/g4k_dir_mv_%d", (int)getpid());
    (void)p_remove(d_a); (void)p_remove(d_b);
    assert(p_mkdir(d_a, 0755) == 0);
    assert(p_rename(d_a, d_b) == 0);
    char mapped_b[256];
    const char *rb = bionic_shim_remap_path(d_b, mapped_b, sizeof(mapped_b));
    struct stat st_b;
    assert(stat(rb, &st_b) == 0 && S_ISDIR(st_b.st_mode));
    assert(p_remove(d_b) == 0);
    assert(stat(rb, &st_b) != 0);

    /* 2. Verify multi-mode Normal + Night XML lifecycle + clean release of ALL loaded modes */
    memset(&g_m, 0, sizeof(g_m));
    cam3ad_mfnr_ops_t mops;
    memset(&mops, 0, sizeof(mops));
    mops.model_init_with_xml = mock_model_init;
    mops.model_release = mock_model_release;
    mops.create_dn_res = mock_create_dn;
    mops.release_dn_res = mock_release_dn;
    mops.network_denoise_in_raw = mock_stage1;
    mops.mfnr_network_denoise_in_raw = mock_stage2;
    mops.create_hdr_res = mock_create_hdr;
    mops.create_hdr_deghost_res = mock_create_deghost_hdr;
    mops.release_hdr_res = mock_release_hdr;
    mops.mfnr_network_denoise_hdr_in_raw = mock_raw_hdr10;
    mops.mfnr_network_denoise_hdr_in_raw_10 = mock_raw_hdr10;
    mops.mfnr_network_denoise_deghost_hdr = mock_deghost_hdr10;
    mops.mfnr_network_denoise_deghost_hdr_10 = mock_deghost_hdr10;
    mops.network_denoise_in_hdr_raw = mock_single_hdr;

    cam3ad_mfnr_ctx_t mctx;
    assert(cam3ad_mfnr_init_with_ops(&mctx, &mops, "/vendor/etc/camera/mfnr_network_denoise_config.xml", NX_MFNR_MODE_NORMAL) == 0);
    assert(cam3ad_mfnr_mode_is_loaded(&mctx, NX_MFNR_MODE_NORMAL));
    assert(!cam3ad_mfnr_mode_is_loaded(&mctx, NX_MFNR_MODE_NIGHT));
    assert(cam3ad_mfnr_ensure_mode(&mctx, "/vendor/etc/camera/mfnr_network_denoise_config_night.xml", NX_MFNR_MODE_NIGHT) == 0);
    assert(cam3ad_mfnr_ensure_mode(&mctx, "/vendor/etc/camera/mfnr_network_denoise_config_night.xml", NX_MFNR_MODE_NIGHT) == 0); /* idempotent */
    assert(g_m.init_calls == 2 && g_m.init_modes[0] == NX_MFNR_MODE_NORMAL && g_m.init_modes[1] == NX_MFNR_MODE_NIGHT);
    assert(cam3ad_mfnr_mode_is_loaded(&mctx, NX_MFNR_MODE_NIGHT));

    /* 3. Verify direct Stage 3 calls with hdesc.ccm == NULL ALWAYS inject non-NULL identity 3x3 CCM */
    const uint32_t W = 128u, H = 96u, STR = (W * 5u) / 4u, SB = STR * H;
    const size_t npix = (size_t)W * (size_t)H;
    uint16_t *u_n0 = (uint16_t *)malloc(npix * sizeof(uint16_t));
    uint16_t *u_n1 = (uint16_t *)malloc(npix * sizeof(uint16_t));
    uint16_t *u_s0 = (uint16_t *)malloc(npix * sizeof(uint16_t));
    uint16_t *u_s1 = (uint16_t *)malloc(npix * sizeof(uint16_t));
    uint16_t *u_out = (uint16_t *)malloc(npix * sizeof(uint16_t));
    assert(u_n0 && u_n1 && u_s0 && u_s1 && u_out);
    for (size_t i = 0u; i < npix; i++) {
        uint16_t base = (i < npix / 4u) ? 1020u : (uint16_t)(260u + ((i * 17u) & 63u));
        u_n0[i] = base;
        u_n1[i] = (uint16_t)(base > 10u ? base - 2u : base);
        u_s0[i] = (uint16_t)(64u + (base - 64u) / 4u);
        u_s1[i] = u_s0[i];
    }
    cam3ad_mfnr_frame_desc_t fd;
    memset(&fd, 0, sizeof(fd));
    fd.camera_id = 0; fd.mode_id = NX_MFNR_MODE_NORMAL; fd.width = (int32_t)W; fd.height = (int32_t)H;
    fd.num_frames = 2; fd.iso[0] = 400; fd.iso[1] = 400; fd.black_level = 64.0f; fd.white_level = 1023.0f;
    fd.network_input_depth_gain = 1.0f; fd.depth_gain = 1.0f;
    cam3ad_mfnr_hdr_desc_t hd;
    memset(&hd, 0, sizeof(hd));
    hd.low_raw = u_s0; hd.low_raw2 = u_s1; hd.low_black_level = 64.0f; hd.low_white_level = 1023.0f;
    hd.iso_low = 100; hd.use_10bit_output = true; hd.wb_r = 1.8f; hd.wb_gr = 1.0f; hd.wb_gb = 1.0f; hd.wb_b = 1.5f;
    hd.hdr_gain = 4.0f; hd.adrc_gain = 1.8f; hd.ccm = NULL;
    uint16_t *pair[2] = { u_n0, u_n1 };
    assert(cam3ad_mfnr_run_stage3_raw_hdr(&mctx, &fd, &hd, pair, u_out) == 0);
    assert(g_m.last_ccm_nonnull && g_m.last_ccm_is_identity && fabsf(g_m.last_adrc_gain - 1.8f) < 1e-4f);
    assert(cam3ad_mfnr_run_stage3_deghost_hdr(&mctx, &fd, &hd, pair, u_out) == 0);
    assert(g_m.last_ccm_nonnull && g_m.last_ccm_is_identity && fabsf(g_m.last_adrc_gain - 1.8f) < 1e-4f);

    /* 4. Orchestrator default USED_STOCK_SO=1 matrix (MFNR Normal/Night, 2x ISZ cam_id=30, DeghostHDR, OV50E40 Lag Guard, Total Lag Downgrade, OCL Override, Non-Silent Failure Fallback) */
    uint8_t *shm = (uint8_t *)calloc(6u, SB);
    uint8_t *out_nv12 = (uint8_t *)calloc(1u, W * H * 3u / 2u);
    assert(shm && out_nv12);
    for (uint32_t f = 0u; f < 4u; f++) {
        assert(cam3ad_m3_pack_mipi_raw10((f & 1u) ? u_n1 : u_n0, W, H, STR, shm + (size_t)f * SB) == 0);
    }
    assert(cam3ad_m3_pack_mipi_raw10(u_s0, W, H, STR, shm + 4u * SB) == 0);
    assert(cam3ad_m3_pack_mipi_raw10(u_s1, W, H, STR, shm + 5u * SB) == 0);

    g4k_m4_spy_t m4spy;
    memset(&m4spy, 0, sizeof(m4spy));
    cam3ad_m3_m4_fusion_ops_t fops;
    memset(&fops, 0, sizeof(fops));
    fops.user_ctx = &m4spy;
    fops.get_rss_kb = g4k_rss_kb;
    fops.stock_mfnr_ctx = &mctx;
    fops.render_m4_still = g4k_render_m4;

    cam3ad_m3_mf_req_t req;
    cam3ad_m3_mf_resp_t resp;

    /* 4a. Default Stage 2 MFNR Normal -> USED_STOCK_SO=1, mode_id=1, ocl_dispatches >= 1 */
    memset(&req, 0, sizeof(req));
    req.frame_id = 1u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
    req.width = W; req.height = H; req.stride = STR; req.black_level = 64u; req.white_level = 1023u;
    req.num_normal = 3u; req.num_short = 0u; req.total_shm_bytes = 6u * SB;
    req.wb_r = 1.8f; req.wb_g = 1.0f; req.wb_b = 1.5f; req.adrc_gain = 1.9f; req.hdr_gain = 1.0f;
    for (uint32_t i = 0u; i < 3u; i++) {
        req.slots[i].shm_offset = i * SB; req.slots[i].byte_length = SB;
        req.slots[i].sensor_gain = 4.0f; req.slots[i].digital_gain = 1.0f; req.slots[i].iso = 800;
    }
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) == 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
    assert(resp.ocl_dispatches >= 1u && g_m.last_mode_id == NX_MFNR_MODE_NORMAL);

    /* 4b. Night MFNR on cam_id=0 -> uses Night XML mode_id=2 */
    req.flags = CAM3AD_M3_MF_F_NIGHT_MODE;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u && g_m.last_mode_id == NX_MFNR_MODE_NIGHT);

    /* 4c. Night MFNR on 2x ISZ cam_id=30 -> safely uses Normal XML mode_id=1 (Night XML lacks cam_id=30!) */
    req.camera_id = 30u; req.flags = CAM3AD_M3_MF_F_NIGHT_MODE | CAM3AD_M3_MF_F_ISZ_2X;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u && g_m.last_mode_id == NX_MFNR_MODE_NORMAL);

    /* 4d. Stage 3 DeghostHDR (4N+2S) -> USED_STOCK_SO=1, deghost_hdr_10 called, hl_recovery > 90%, M4 drc <= 1.35 */
    memset(&req, 0, sizeof(req));
    req.frame_id = 4u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE3_DGHDR;
    req.width = W; req.height = H; req.stride = STR; req.black_level = 64u; req.white_level = 1023u;
    req.num_normal = 4u; req.num_short = 2u; req.total_shm_bytes = 6u * SB;
    req.wb_r = 1.8f; req.wb_g = 1.0f; req.wb_b = 1.5f; req.adrc_gain = 2.4f; req.hdr_gain = 4.0f;
    for (uint32_t i = 0u; i < 6u; i++) {
        req.slots[i].shm_offset = i * SB; req.slots[i].byte_length = SB;
        req.slots[i].sensor_gain = (i < 4u) ? 4.0f : 1.0f; req.slots[i].digital_gain = 1.0f;
        req.slots[i].iso = (i < 4u) ? 400 : 100; req.slots[i].is_short = (i >= 4u) ? 1u : 0u;
    }
    int dg_before = g_m.deghost_hdr10_calls;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
    assert(g_m.deghost_hdr10_calls == dg_before + 1 && g_m.last_ccm_nonnull);
    assert(resp.m3_hl_recovery_pct >= 90.0f && resp.post_m3_drc_gain <= 1.35f && m4spy.eff_drc <= 1.35f);

    /* 4e. OV50E40 1-frame lag on short[0] (slot 4 = normal, slot 5 = -2EV): promotes slot 5 -> raw_hdr_10! */
    assert(cam3ad_m3_pack_mipi_raw10(u_n0, W, H, STR, shm + 4u * SB) == 0);
    int rh_before = g_m.raw_hdr10_calls;
    dg_before = g_m.deghost_hdr10_calls;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
    assert(g_m.raw_hdr10_calls == rh_before + 1 && g_m.deghost_hdr10_calls == dg_before);

    /* 4f. Total bracket lag (both slot 4 & slot 5 = normal): downgrades to Stock Stage 2 MFNR & preserves M4 DRC! */
    assert(cam3ad_m3_pack_mipi_raw10(u_n1, W, H, STR, shm + 5u * SB) == 0);
    int s2_before = g_m.stage2_calls;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
    assert(g_m.stage2_calls == s2_before + 1 && resp.route_used == CAM3AD_M3_ROUTE_STAGE2_MFNR && resp.short_used == 0u);
    assert(resp.post_m3_drc_gain >= 2.39f && m4spy.eff_drc >= 2.39f);

    /* 4g. Explicit CAM3AD_M3_MF_F_OCL_KERNEL_ONLY override -> bypasses Stock .so, uses 32-kernel OCL */
    assert(cam3ad_m3_pack_mipi_raw10(u_s0, W, H, STR, shm + 4u * SB) == 0);
    assert(cam3ad_m3_pack_mipi_raw10(u_s1, W, H, STR, shm + 5u * SB) == 0);
    req.flags = CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) == 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u);

    /* 4h. Stock .so failure -> non-silent fallback to 32-kernel OCL (zero crash/leak) */
    req.flags = 0u;
    g_m.fail_create_dn = true;
    assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) == 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u);
    assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
    g_m.fail_create_dn = false;

    /* 5. Clean multi-mode teardown releases BOTH Normal (1) and Night (2) */
    cam3ad_mfnr_destroy(&mctx);
    assert(g_m.release_calls == 2 && g_m.release_modes[0] == NX_MFNR_MODE_NORMAL && g_m.release_modes[1] == NX_MFNR_MODE_NIGHT);
    bionic_elf_ctx_destroy(&elf);

    free(shm); free(out_nv12);
    free(u_n0); free(u_n1); free(u_s0); free(u_s1); free(u_out);
    printf("GATE4K_WAVE14_STOCK_SO_DEFAULT_PASS init=%d rel=%d s2=%d hdr10=%d dghdr10=%d\n",
           g_m.init_calls, g_m.release_calls, g_m.stage2_calls, g_m.raw_hdr10_calls, g_m.deghost_hdr10_calls);
    return 0;
}
'''


def gate4k_wave14_stock_so_default_and_elf_closure(repo: pathlib.Path, cc: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    # Part A: Real Stock ELF 0-UNDEF symbol closure audit when Stock libs are present on xiaoxin
    stock_dir = pathlib.Path("/root/stock_cam_libs_extra")
    if (stock_dir / "libmfnr_network.so").is_file() and (stock_dir / "libtensorflowlite_jni.so").is_file():
        shims_txt = (cam3ad / "bionic_shims.c").read_text(encoding="utf-8")
        ocl_txt = (cam3ad / "cam3ad_stock_opencl_shim.c").read_text(encoding="utf-8")
        provided = set(re.findall(r'ADD_(?:CORE|FALLBACK)\("([^"]+)"', shims_txt))
        kd_m = re.search(r"k_direct\[\]\s*=\s*\{(.*?)\};", shims_txt, re.S)
        assert kd_m is not None
        k_direct_syms = set(re.findall(r'"([^"]+)"', kd_m.group(1)))
        for remapped_sym in ("mkdir", "remove", "rename"):
            assert remapped_sym not in k_direct_syms, f"{remapped_sym} must use bionic_shim_remap_path, not k_direct"
            assert remapped_sym in provided, f"{remapped_sym} missing ADD_CORE wrapper"
        provided |= k_direct_syms
        provided |= set(re.findall(r'bionic_elf_add_shim\([^,]+,\s*"([^"]+)"', ocl_txt))

        libs = ["libtensorflowlite_jni.so", "libtflite_model_denoised_528_528.so", "libmfnr_network.so"]
        inter_defs: set[str] = set()
        all_undefs: set[str] = set()
        for lib in libs:
            out = subprocess.check_output(["readelf", "-Ws", "--wide", str(stock_dir / lib)], text=True)
            for ln in out.splitlines():
                p = ln.split()
                if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit():
                    sym = p[7].split("@")[0]
                    if not sym:
                        continue
                    if p[6] == "UND":
                        all_undefs.add(sym)
                    else:
                        inter_defs.add(sym)
        missing = sorted((all_undefs - inter_defs) - provided)
        assert not missing, f"Missing Stock libmfnr_network.so symbols: {missing}"
        ocl_syms = re.findall(r"^\s*OCL_SYM\((\w+)\)", ocl_txt, re.M)
        assert len(ocl_syms) == 56, f"Expected 56 OpenCL symbols, got {len(ocl_syms)}"
        print(f"  [PASS] Gate 4K-A Real Stock ELF Static Closure Audit: 0/{len(all_undefs - inter_defs)} missing UNDEFs across 3 Stock .so + 56/56 OpenCL + mkdir/remove/rename remapped")

    # Part B: Dual-compiler ASan+LSan+UBSan functional matrix
    compilers = find_host_compilers(cc)
    assert len(compilers) >= 1
    with tempfile.TemporaryDirectory(prefix="m3f_g4k_") as td:
        tdp = pathlib.Path(td)
        src = tdp / "g4k.c"
        src.write_text(GATE4K_STOCK_SO_HARNESS_C, encoding="utf-8", newline="\n")
        tc_names: list[str] = []
        last_line = ""
        for idx, (label, tc) in enumerate(compilers):
            exe = tdp / f"g4k_{idx}"
            subprocess.run([
                tc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src),
                str(cam3ad / "cam3ad_m3_m4_fusion.c"),
                str(cam3ad / "cam3ad_stock_opencl_shim.c"),
                str(cam3ad / "cam3ad_mfnr_network.c"),
                str(cam3ad / "bionic_elf.c"),
                str(cam3ad / "bionic_shims.c"),
                "-lm", "-lz", "-lpthread", "-o", str(exe),
            ], check=True, timeout=180)
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            res = subprocess.run([str(exe)], env=env, check=False, capture_output=True, text=True, timeout=120)
            assert res.returncode == 0 and "GATE4K_WAVE14_STOCK_SO_DEFAULT_PASS" in res.stdout, (
                f"[{label} Gate 4K] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
            assert "stock_so_rc=" in res.stderr, f"[{label} Gate 4K] Expected explicit non-silent stock_so_rc fallback log in stderr!"
            last_line = [ln.strip() for ln in res.stdout.splitlines() if "GATE4K_WAVE14_STOCK_SO_DEFAULT_PASS" in ln][0]
            tc_names.append(label)
        print(f"  [PASS] Gate 4K-B Wave 14 Dual-Compiler ({'+'.join(tc_names)}) Stock-Default USED_STOCK_SO=1 / Night-XML / CCM-NonNULL / Lag-Guard / Path-Remap: {last_line}")



GATE4L_WAVE15_HARNESS_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bionic_elf.h"
#include "bionic_shims.h"
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

typedef void *(*cl_svm_alloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void  (*cl_svm_free_fn)(void *, void *);
typedef void *(*cl_create_buf_fn)(void *, uint64_t, size_t, void *, int32_t *);
typedef void *(*cl_create_sub_fn)(void *, uint64_t, uint32_t, const void *, int32_t *);
typedef int32_t (*cl_rel_mem_fn)(void *);
struct sub_region { size_t origin; size_t size; };

static int g_mock_ccm_ok = 0;

static void mock_init_xml(const char *xml, int32_t mode) { (void)xml; (void)mode; }
static void mock_rel_model(int32_t mode) { (void)mode; }
static nx_mfnr_denoising_resource_t *mock_create_dn(
    int32_t mode_id, int32_t cam_id, int32_t w, int32_t h, int32_t nums, int32_t *iso,
    float bl, float wl, int32_t cfa, float ndg, float dg)
{
	(void)mode_id; (void)cam_id; (void)w; (void)h; (void)nums; (void)iso;
	(void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	return (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(nx_mfnr_denoising_resource_t));
}
static void mock_rel_dn(nx_mfnr_denoising_resource_t *r) { free(r); }
static void mock_dn_1f(uint16_t *in, nx_mfnr_denoising_resource_t *r, uint16_t *out)
{
	(void)r; memcpy(out, in, 64u * 64u * sizeof(uint16_t));
}
static void mock_dn_mf(uint16_t **in, nx_mfnr_denoising_resource_t *r, uint16_t *out)
{
	(void)r; memcpy(out, in[0], 64u * 64u * sizeof(uint16_t));
}
static nx_mfnr_hdr_resource_t *mock_create_hdr(
    uint16_t *low_raw, float low_bl, float low_wl, int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t l, int32_t t, int32_t r, int32_t b, float *lsc, int32_t lw, int32_t lh,
    float isp_g, float *ccm)
{
	(void)low_raw; (void)low_bl; (void)low_wl; (void)iso_low;
	(void)wb_r; (void)wb_gr; (void)wb_gb; (void)wb_b; (void)hdr_gain;
	(void)l; (void)t; (void)r; (void)b; (void)lsc; (void)lw; (void)lh; (void)isp_g;
	assert(ccm != NULL);
	for (int i = 0; i < 9; i++) assert(isfinite(ccm[i]));
	g_mock_ccm_ok = 1;
	nx_mfnr_hdr_resource_t *h = (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(*h));
	h->ccm = ccm;
	return h;
}
static void mock_rel_hdr(nx_mfnr_hdr_resource_t *h) { free(h); }
static void mock_hdr_run(uint16_t **in, nx_mfnr_denoising_resource_t *r, nx_mfnr_hdr_resource_t *h, uint16_t *out)
{
	(void)r; (void)h; memcpy(out, in[0], 64u * 64u * sizeof(uint16_t));
}

struct tsan_ocl_arg {
	cl_svm_alloc_fn svm_alloc;
	cl_svm_free_fn  svm_free;
	cl_create_buf_fn buf_create;
	cl_rel_mem_fn    buf_rel;
};

static void *
tsan_ocl_worker(void *arg)
{
	struct tsan_ocl_arg *a = (struct tsan_ocl_arg *)arg;
	for (int i = 0; i < 400; i++) {
		void *p = a->svm_alloc(NULL, 0u, 4096u, 64u);
		if (p != NULL) {
			memset(p, (i & 0xff), 64u);
			a->svm_free(NULL, p);
		}
		int32_t err = 0;
		void *m = a->buf_create(NULL, 0u, 2048u, NULL, &err);
		if (m != NULL) {
			assert(err == 0);
			assert(a->buf_rel(m) == 0);
		}
	}
	return NULL;
}

int
main(void)
{
	/* 1. Strict < 368 MiB Jetsam planner across RSS x warm x route matrix */
	const uint32_t rss_mb[] = { 80u, 140u, 190u, 230u, 260u, 300u, 320u };
	const struct { uint32_t nn, ns; cam3ad_m3_route_t rt; } cases[] = {
		{ 1u, 0u, CAM3AD_M3_ROUTE_STAGE1_AI_1F },
		{ 4u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR },
		{ 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR },
		{ 2u, 1u, CAM3AD_M3_ROUTE_STAGE3_HDR },
		{ 4u, 1u, CAM3AD_M3_ROUTE_STAGE3_HDR },
		{ 4u, 2u, CAM3AD_M3_ROUTE_STAGE3_DGHDR },
	};
	for (size_t ri = 0; ri < sizeof(rss_mb) / sizeof(rss_mb[0]); ri++) {
		for (int wm = 0; wm <= 1; wm++) {
			for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
				cam3ad_m3_jetsam_plan_t p;
				assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, cases[ci].nn, cases[ci].ns,
				    cases[ci].rt, rss_mb[ri] * 1024u, wm != 0, 384u, 512u, &p) == 0);
				assert(p.predicted_peak_mb < 368u);
				if (p.route != CAM3AD_M3_ROUTE_BYPASS_1F) {
					uint32_t ocl_mb = (uint32_t)(p.ocl_mem_limit_bytes / (1024u * 1024u));
					assert(ocl_mb >= p.m3_internal_mb);
					uint32_t base_mb = p.predicted_peak_mb - p.raw16_frames_mb - p.m3_internal_mb;
					assert(base_mb + p.raw16_frames_mb + ocl_mb < 368u);
				}
			}
		}
	}

	/* 2. OpenCL SVM & cl_mem table saturation -> fail-closed with 0 leaks + subbuffer overflow guard */
	cam3ad_stock_opencl_reset_stats();
	cam3ad_stock_opencl_set_mem_limit(0u);
	cl_svm_alloc_fn fn_svm_alloc = (cl_svm_alloc_fn)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	cl_svm_free_fn  fn_svm_free  = (cl_svm_free_fn)cam3ad_stock_opencl_lookup_sym("clSVMFree");
	cl_create_buf_fn fn_buf_new  = (cl_create_buf_fn)cam3ad_stock_opencl_lookup_sym("clCreateBuffer");
	cl_create_sub_fn fn_sub_new  = (cl_create_sub_fn)cam3ad_stock_opencl_lookup_sym("clCreateSubBuffer");
	cl_rel_mem_fn    fn_buf_rel  = (cl_rel_mem_fn)cam3ad_stock_opencl_lookup_sym("clReleaseMemObject");
	assert(fn_svm_alloc && fn_svm_free && fn_buf_new && fn_sub_new && fn_buf_rel);

	void *svms[1024];
	for (int i = 0; i < 1024; i++) {
		svms[i] = fn_svm_alloc(NULL, 0u, 128u, 64u);
		assert(svms[i] != NULL);
	}
	assert(fn_svm_alloc(NULL, 0u, 128u, 64u) == NULL); /* #1025 MUST fail-closed */
	for (int i = 0; i < 1024; i++) fn_svm_free(NULL, svms[i]);
	cam3ad_stock_opencl_stats_t ost;
	cam3ad_stock_opencl_get_stats(&ost);
	assert(ost.svm_live_bytes == 0u && ost.mem_rejects_oom >= 1u);

	void *bufs[256];
	int32_t err = 0;
	for (int i = 0; i < 256; i++) {
		bufs[i] = fn_buf_new(NULL, 0u, 128u, NULL, &err);
		assert(bufs[i] != NULL && err == 0);
	}
	assert(fn_buf_new(NULL, 0u, 128u, NULL, &err) == NULL && err != 0); /* #257 fail-closed */
	struct sub_region bad_ovf = { .origin = SIZE_MAX - 8u, .size = 16u };
	assert(fn_sub_new(bufs[0], 0u, 0u, &bad_ovf, &err) == NULL && err != 0);
	for (int i = 0; i < 256; i++) assert(fn_buf_rel(bufs[i]) == 0);
	cam3ad_stock_opencl_get_stats(&ost);
	assert(ost.svm_live_bytes == 0u && ost.buf_live_bytes == 0u);

	/* 3. NaN/Inf rejection, unloaded mode guard, cam_id=30 Night guard, NaN CCM fallback */
	cam3ad_mfnr_ops_t mops;
	memset(&mops, 0, sizeof(mops));
	mops.model_init_with_xml = mock_init_xml;
	mops.model_release = mock_rel_model;
	mops.create_dn_res = mock_create_dn;
	mops.release_dn_res = mock_rel_dn;
	mops.network_denoise_in_raw = mock_dn_1f;
	mops.mfnr_network_denoise_in_raw = mock_dn_mf;
	mops.create_hdr_res = mock_create_hdr;
	mops.release_hdr_res = mock_rel_hdr;
	mops.mfnr_network_denoise_hdr_in_raw = mock_hdr_run;
	mops.mfnr_network_denoise_hdr_in_raw_10 = mock_hdr_run;

	cam3ad_mfnr_ctx_t mctx;
	assert(cam3ad_mfnr_init_with_ops(&mctx, &mops, "/tmp/mock_normal.xml", NX_MFNR_MODE_NORMAL) == 0);

	uint16_t raw0[64u * 64u] = { 0 }, raw1[64u * 64u] = { 0 }, raw_s[64u * 64u] = { 0 }, out[64u * 64u] = { 0 };
	uint16_t *ptrs[2] = { raw0, raw1 };
	cam3ad_mfnr_frame_desc_t fd;
	memset(&fd, 0, sizeof(fd));
	fd.camera_id = 0; fd.mode_id = NX_MFNR_MODE_NORMAL; fd.width = 64; fd.height = 64;
	fd.num_frames = 2; fd.iso[0] = 400; fd.iso[1] = 400;
	fd.black_level = 64.0f; fd.white_level = 1023.0f; fd.cfa = 0;
	fd.network_input_depth_gain = 1.0f; fd.depth_gain = 1.0f;

	/* NaN black_level rejected */
	fd.black_level = NAN;
	assert(cam3ad_mfnr_run_stage2_multiframe(&mctx, &fd, ptrs, out) == -2 && mctx.last_run_rc == -2);
	fd.black_level = 64.0f;

	/* Inf depth_gain rejected */
	fd.depth_gain = INFINITY;
	assert(cam3ad_mfnr_run_stage2_multiframe(&mctx, &fd, ptrs, out) == -2);
	fd.depth_gain = 1.0f;

	/* cam_id=30 + Night XML rejected */
	fd.camera_id = 30; fd.mode_id = NX_MFNR_MODE_NIGHT;
	assert(cam3ad_mfnr_run_stage2_multiframe(&mctx, &fd, ptrs, out) == -2);
	fd.camera_id = 0;

	/* Unloaded mode_id (MOON) rejected cleanly without crash */
	fd.mode_id = NX_MFNR_MODE_MOON;
	assert(cam3ad_mfnr_run_stage2_multiframe(&mctx, &fd, ptrs, out) == -4);
	fd.mode_id = NX_MFNR_MODE_NORMAL;

	/* NaN in pack_adrc_preview_brightness safely clamped */
	float pk_nan = cam3ad_mfnr_pack_adrc_preview_brightness(NAN, INFINITY);
	assert(isfinite(pk_nan) && pk_nan >= 0.99f && pk_nan <= 1.01f);

	/* NaN in HDR CCM substituted with finite identity CCM */
	float bad_ccm[9] = { NAN, 0, 0, 0, 1, 0, 0, 0, 1 };
	cam3ad_mfnr_hdr_desc_t hd;
	memset(&hd, 0, sizeof(hd));
	hd.low_raw = raw_s; hd.low_black_level = 64.0f; hd.low_white_level = 1023.0f;
	hd.iso_low = 100; hd.wb_r = 1.8f; hd.wb_gr = 1.0f; hd.wb_gb = 1.0f; hd.wb_b = 1.6f;
	hd.hdr_gain = 4.0f; hd.isp_gain = 1.0f; hd.ccm = bad_ccm;
	g_mock_ccm_ok = 0;
	assert(cam3ad_mfnr_run_stage3_raw_hdr(&mctx, &fd, &hd, ptrs, out) == 0 && g_mock_ccm_ok == 1);

	/* NaN hdr_gain rejected */
	hd.hdr_gain = NAN;
	assert(cam3ad_mfnr_run_stage3_raw_hdr(&mctx, &fd, &hd, ptrs, out) == -3);
	cam3ad_mfnr_destroy(&mctx);

	/* 4. Flat-dir /vendor/etc/camera/ remap fallback */
	char tdir[] = "/tmp/w15_remap_XXXXXX";
	assert(mkdtemp(tdir) != NULL);
	char flat_xml[512];
	snprintf(flat_xml, sizeof(flat_xml), "%s/mfnr_network_denoise_config_night.xml", tdir);
	FILE *fp = fopen(flat_xml, "wb");
	assert(fp != NULL);
	fputs("<cfg/>", fp);
	fclose(fp);
	bionic_elf_ctx_t elf;
	assert(bionic_elf_ctx_init(&elf, tdir) == 0);
	assert(bionic_shims_register(&elf) == 0);
	char remapped[512];
	const char *rpath = bionic_shim_remap_path("/vendor/etc/camera/mfnr_network_denoise_config_night.xml",
	    remapped, sizeof(remapped));
	assert(strcmp(rpath, flat_xml) == 0);
	unlink(flat_xml);
	rmdir(tdir);
	bionic_elf_ctx_destroy(&elf);

	/* 5. Non-silent stock_so_init_rc fallback + CAM3AD_M3_RESP_F_STOCK_SO_FAILED when stock_mfnr_ctx==NULL */
	const uint32_t W = 64u, H = 64u, STR = 80u, SB = STR * H;
	uint8_t *shm = (uint8_t *)calloc(2u, SB);
	uint8_t *out_raw10 = (uint8_t *)calloc(1u, SB);
	assert(shm && out_raw10);
	cam3ad_m3_mf_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = 15u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
	req.width = W; req.height = H; req.stride = STR; req.black_level = 64u; req.white_level = 1023u;
	req.num_normal = 2u; req.total_shm_bytes = 2u * SB;
	req.flags = CAM3AD_M3_MF_F_SKIP_M4_ISP; /* default Stock .so requested (no OCL_KERNEL_ONLY) */
	req.wb_r = 1.8f; req.wb_g = 1.0f; req.wb_b = 1.6f; req.adrc_gain = 1.0f; req.hdr_gain = 1.0f;
	for (uint32_t i = 0u; i < 2u; i++) {
		req.slots[i].shm_offset = i * SB; req.slots[i].byte_length = SB;
		req.slots[i].sensor_gain = 4.0f; req.slots[i].digital_gain = 1.0f; req.slots[i].iso = 400;
	}
	cam3ad_m3_m4_fusion_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.stock_mfnr_ctx = NULL;
	ops.stock_so_init_rc = -7;
	cam3ad_m3_mf_resp_t resp;
	assert(cam3ad_m3_m4_execute_multiframe(&ops, &req, shm, 2u * SB, out_raw10, SB, &resp) == 0);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) == 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_STOCK_SO_FAILED) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
	free(shm); free(out_raw10);

	/* 6. Multi-threaded OpenCL SVM + cl_mem stress (TSan safe, 0 leaks) */
	struct tsan_ocl_arg targ = { fn_svm_alloc, fn_svm_free, fn_buf_new, fn_buf_rel };
	pthread_t th[4];
	for (int t = 0; t < 4; t++) assert(pthread_create(&th[t], NULL, tsan_ocl_worker, &targ) == 0);
	for (int t = 0; t < 4; t++) assert(pthread_join(th[t], NULL) == 0);
	cam3ad_stock_opencl_get_stats(&ost);
	assert(ost.svm_live_bytes == 0u && ost.buf_live_bytes == 0u);

	printf("GATE4L_WAVE15_HARDENING_PASS\n");
	return 0;
}
"""


def gate4l_wave15_stock_so_hardening_and_tsan(repo: pathlib.Path, cc: str) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    compilers = find_host_compilers(cc)
    assert len(compilers) >= 1
    with tempfile.TemporaryDirectory(prefix="m3f_g4l_") as td:
        tdp = pathlib.Path(td)
        src = tdp / "g4l.c"
        src.write_text(GATE4L_WAVE15_HARNESS_C, encoding="utf-8", newline="\n")
        tc_names: list[str] = []
        tus = [
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
        ]
        for idx, (label, tc) in enumerate(compilers):
            # ASan + LSan + UBSan
            exe_a = tdp / f"g4l_asan_{idx}"
            subprocess.run([
                tc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_a),
            ], check=True, timeout=180)
            env_a = os.environ.copy()
            env_a["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env_a["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            ra = subprocess.run([str(exe_a)], env=env_a, capture_output=True, text=True, timeout=120)
            assert ra.returncode == 0 and "GATE4L_WAVE15_HARDENING_PASS" in ra.stdout, (
                f"[{label} Gate 4L ASan] rc={ra.returncode}\nSTDOUT:\n{ra.stdout}\nSTDERR:\n{ra.stderr}"
            )
            assert "stock_so_init_rc=-7" in ra.stderr, (
                f"[{label} Gate 4L] Expected explicit non-silent stock_so_init_rc=-7 log in stderr!"
            )

            # TSan
            exe_t = tdp / f"g4l_tsan_{idx}"
            subprocess.run([
                tc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_t),
            ], check=True, timeout=180)
            env_t = os.environ.copy()
            env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            rt = subprocess.run(wrap_setarch_r([str(exe_t)]), env=env_t, capture_output=True, text=True, timeout=120)
            assert rt.returncode == 0 and "GATE4L_WAVE15_HARDENING_PASS" in rt.stdout, (
                f"[{label} Gate 4L TSan] rc={rt.returncode}\nSTDOUT:\n{rt.stdout}\nSTDERR:\n{rt.stderr}"
            )
            tc_names.append(label)
        print(
            f"  [PASS] Gate 4L Wave 15 Dual-Compiler ({'+'.join(tc_names)}) ASan+UBSan+TSan: "
            f"<368MiB strict Jetsam, SVM/cl_mem saturation 0-leak, NaN/Inf/unloaded-mode guards, "
            f"flat-dir remap, non-silent stock_so_init_rc=-7 & 4T TSan PASS"
        )


def gate5_cross_compile_dual_arch(repo: pathlib.Path) -> None:
    xnu_clang = pathlib.Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = pathlib.Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not xnu_clang.is_file() or not ios_sdk.is_dir():
        print("  [SKIP] Gate 5 cross-compile (xnu-clang/iPhoneOS.sdk not present)")
        return

    env = os.environ.copy()
    env["PATH"] = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    with tempfile.TemporaryDirectory(prefix="m3f_ios_") as td:
        tdp = pathlib.Path(td)
        # 1. arm64e cam3ad_client.o (for libredwood-torch26.dylib)
        cli_obj = tdp / "cam3ad_client.arm64e.o"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64e", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            "-c", str(usr / "cam3ad_client.c"), "-o", str(cli_obj),
        ], env=env, check=True)
        assert FORBIDDEN_TOKEN.encode() not in cli_obj.read_bytes().lower()

        # 2. arm64 cam3ad (14-TU in cam-m3, 15-TU with cam3ad_m2_cdm.c on mainline) + custom-x18-abi + codesign -v
        all_tus = [
            "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
            "cam3ad_ipehwl.c", "cam3ad_csl_shim.c", "cam3ad_spectra_exec.c",
            "cam3ad_swreg.c", "bionic_elf.c", "bionic_shims.c",
            "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c", "cam3ad_udc_dehaze.c",
            "cam3ad_m3_m4_fusion.c",
        ]
        if (cam3ad / "cam3ad_m2_cdm.c").is_file():
            all_tus.insert(5, "cam3ad_m2_cdm.c")
        out_bin = tdp / "cam3ad_m3f_arm64"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            *(str(cam3ad / s) for s in all_tus),
            "-lm", "-lz", "-lpthread", "-o", str(out_bin),
        ], env=env, check=True)
        ent = cam3ad / "cam3ad.entitlements"
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent), str(out_bin)], env=env, check=True)
        subprocess.run(["codesign", "-v", str(out_bin)], env=env, check=True)
        bb = out_bin.read_bytes()
        assert b"\xfa\xde\x71\x71" in bb and b"com.apple.private.custom-x18-abi" in bb
        assert b"--diag-json" in bb and b"nx789j.cam3ad.diag.v1" in bb and b"resident_threads" in bb
        assert FORBIDDEN_TOKEN.encode() not in bb.lower()
        # 1b. arm64e camera_isp_spectra.o (for libredwood-torch26.dylib)
        sp_obj = tdp / "camera_isp_spectra.arm64e.o"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64e", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            "-c", str(usr / "camera_isp_spectra.c"), "-o", str(sp_obj),
        ], env=env, check=True)
        assert FORBIDDEN_TOKEN.encode() not in sp_obj.read_bytes().lower()

        # 2b. Verify 0 PrivateFrameworks linked into cam3ad via otool -L / llvm-objdump --macho --dylibs-used
        otool_bin = shutil.which("otool", path=env["PATH"])
        if otool_bin:
            dylibs_out = subprocess.check_output([otool_bin, "-L", str(out_bin)], env=env, text=True)
        else:
            od_bin = "/usr/bin/llvm-objdump-18" if pathlib.Path("/usr/bin/llvm-objdump-18").exists() else "llvm-objdump"
            dylibs_out = subprocess.check_output([od_bin, "--macho", "--dylibs-used", str(out_bin)], env=env, text=True)
        assert "PrivateFrameworks" not in dylibs_out, f"Forbidden PrivateFrameworks in cam3ad:\n{dylibs_out}"
        print(f"  [PASS] Gate 5 Dual-Arch iOS Cross-Compile: arm64e cam3ad_client.o ({cli_obj.stat().st_size:,} B) + "
              f"arm64e camera_isp_spectra.o ({sp_obj.stat().st_size:,} B) + "
              f"arm64 {len(all_tus)}-TU cam3ad ({out_bin.stat().st_size:,} B, custom-x18-abi, 0 PrivateFrameworks, codesign -v PASS)")

        # 3. Gate 5B: Real ARM64 NEON Codegen & Disassembly Audit (-O2 NEON + -DCAM3AD_FORCE_SCALAR -Werror)
        fus_neon = tdp / "fusion_neon.arm64.o"
        ocl_neon = tdp / "ocl_neon.arm64.o"
        fus_scal = tdp / "fusion_scal.arm64.o"
        ocl_scal = tdp / "ocl_scal.arm64.o"
        base_arm64 = [
            str(xnu_clang), "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}", "-c",
        ]
        subprocess.run(base_arm64 + [str(cam3ad / "cam3ad_m3_m4_fusion.c"), "-o", str(fus_neon)], env=env, check=True)
        subprocess.run(base_arm64 + [str(cam3ad / "cam3ad_stock_opencl_shim.c"), "-o", str(ocl_neon)], env=env, check=True)
        subprocess.run(base_arm64 + ["-DCAM3AD_FORCE_SCALAR", str(cam3ad / "cam3ad_m3_m4_fusion.c"), "-o", str(fus_scal)], env=env, check=True)
        subprocess.run(base_arm64 + ["-DCAM3AD_FORCE_SCALAR", str(cam3ad / "cam3ad_stock_opencl_shim.c"), "-o", str(ocl_scal)], env=env, check=True)

        objdump = "/usr/bin/llvm-objdump-18" if pathlib.Path("/usr/bin/llvm-objdump-18").exists() else "llvm-objdump"
        if shutil.which(objdump) or pathlib.Path(objdump).exists():
            d_fus = subprocess.check_output([objdump, "-d", str(fus_neon)], text=True)
            d_ocl = subprocess.check_output([objdump, "-d", str(ocl_neon)], text=True)
            for fn_tok, pats in [
                ("m3_unpack_raw10_rows", [r"\btbl\b", r"\bushl\b", r"\bushll\b"]),
                ("m3_pack_raw10_rows",   [r"\bumin\b", r"\bshrn\b"]),
                ("m3_mfnr_merge_rows",   [r"\bfsqrt\b[^\n]*\.4s", r"\bfdiv\b[^\n]*\.4s", r"\b(?:bsl|bit|bif)\b"]),
                ("m3_hdr_pass_b_rows",   [r"\bld2\b", r"\bfdiv\b[^\n]*\.4s", r"\bst2\b"]),
            ]:
                m = re.search(rf"(?:<)?_{re.escape(fn_tok)}(?:>)?:(.*?)(?:\n\n|\Z)", d_fus, re.S)
                assert m is not None, f"Missing ARM64 symbol _{fn_tok}"
                body = m.group(1)
                for pat in pats:
                    assert re.search(pat, body), f"Expected NEON instruction {pat} in _{fn_tok}!"
            for fn_tok, alt_tok, pats in [
                ("ocl_cal_alt_mean_down_strip",    "ocl_alt_patch_to_u16x4", [r"\buadd[lw]\b"]),
                ("ocl_temporal_tile_fusion_strip", None,                     [r"\bmla\b[^\n]*\.4s"]),
                ("ocl_max_gray_strip",             None,                     [r"\bld2\b", r"\bfcvtnu\b[^\n]*\.4s"]),
                ("ocl_raw_to_wb_strip",            None,                     [r"\bld2\b", r"\bfcvtnu\b[^\n]*\.4s", r"\bst2\b"]),
                ("ocl_hdr_merge_strip",            None,                     [r"\bld2\b", r"\bfmul\b[^\n]*\.4s", r"\bst2\b"]),
                ("ocl_tm_pre_strip",               None,                     [r"\bld2\b", r"\bfdiv\b[^\n]*\.4s", r"\bfmax(?:nm)?\b[^\n]*\.4s"]),
                ("ocl_gen_merge_strip",            None,                     [r"\bfcvtnu\b[^\n]*\.4s", r"\bst4\b"]),
                ("ocl_dpc_group_strip",            "ocl_dpc_check4_neon",    [r"\bld2\b", r"\bumax\b[^\n]*\.4h", r"\bumaxv\b"]),
                ("ocl_cal_mean_down_strip",        None,                     [r"\buadd[lw]\b", r"\bfcvtnu\b[^\n]*\.4s"]),
                ("ocl_cal_tile_var_strip",         None,                     [r"\buaddw\b", r"\bumin\b[^\n]*\.4h", r"\bumax\b[^\n]*\.4h", r"\bfdiv\b[^\n]*\.4s"]),
                ("ocl_mean_blur_5_land_strip",     None,                     [r"\buadd[lw]\b", r"\bsqdmulh\b[^\n]*\.8h", r"\bext\b"]),
                ("ocl_mean_blur_5_port_strip",     None,                     [r"\buadd[lw]\b", r"\bsqdmulh\b[^\n]*\.8h"]),
                ("ocl_mismatch_strip",             None,                     [r"\bld4\b", r"\buadd[lw]\b", r"\bfmax(?:nm)?\b[^\n]*\.4s"]),
                ("ocl_ghost_mask_strip",           None,                     [r"\bcmhi\b[^\n]*\.8h", r"\band\b[^\n]*\.8b", r"\b(?:umaxv|fmov)\b"]),
                ("ocl_gdown_u16_strip",            None,                     [r"\buaddl\b", r"\b(?:mla|shl)\b[^\n]*\.4s", r"\bfmul\b[^\n]*\.4s"]),
                ("ocl_gdown_f32_strip",            None,                     [r"\bfadd\b[^\n]*\.4s", r"\bf(?:mul|mla)\b[^\n]*\.4s"]),
                ("ocl_merge_laplace_f32_strip",    None,                     [r"\bfadd\b[^\n]*\.4s", r"\bf(?:mul|mla)\b[^\n]*\.4s", r"\bfsub\b[^\n]*\.4s"]),
                ("ocl_merge_laplace_u16_strip",    None,                     [r"\bushll\b", r"\bucvtf\b[^\n]*\.4s", r"\bfsub\b[^\n]*\.4s"]),
                ("ocl_tm_ratio_strip",             None,                     [r"\bfdiv\b[^\n]*\.4s", r"\bfcvtnu\b[^\n]*\.4s", r"\bst2\b"]),
            ]:
                m = re.search(rf"(?:<)?_{re.escape(fn_tok)}(?:>)?:(.*?)(?:\n\n|\Z)", d_ocl, re.S)
                assert m is not None, f"Missing ARM64 symbol _{fn_tok}"
                body = m.group(1)
                if alt_tok is not None:
                    m2 = re.search(rf"(?:<)?_{re.escape(alt_tok)}(?:>)?:(.*?)(?:\n\n|\Z)", d_ocl, re.S)
                    if m2 is not None:
                        body += "\n" + m2.group(1)
                for pat in pats:
                    assert re.search(pat, body), f"Expected NEON instruction {pat} in _{fn_tok}!"
            print("  [PASS] Gate 5B Real ARM64 NEON Disassembly Audit: 23/23 kernels verified "
                  "(4 fusion + 19 OpenCL: unpack/pack/mfnr_merge/hdr_pass_b + 14 W7-W10 + "
                  "gdown_u16/gdown_f32/mlap_f32/mlap_u16/tm_ratio) + scalar fallback -Werror OK")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=str(pathlib.Path(__file__).resolve().parents[2]))
    ap.add_argument("--real-raw-dir", default=os.environ.get("OV50E40_REAL_RAW_DIR", ""))
    args = ap.parse_args()

    repo = pathlib.Path(args.repo)
    cc = os.environ.get("HOST_CC", "/usr/bin/clang-18" if pathlib.Path("/usr/bin/clang-18").exists() else "/usr/bin/clang")
    cxx = os.environ.get("HOST_CXX", "/usr/bin/clang++-18" if pathlib.Path("/usr/bin/clang++-18").exists() else "/usr/bin/clang++")
    print(f"[test_cam_m3_m4_fusion_host] repo={repo} cc={cc} real_raw_dir={args.real_raw_dir or '(synthetic-only)'}")
    gate1_hygiene_and_isolation(repo)
    gate2_3_4_host_asan(repo, cc, cxx, args.real_raw_dir)
    gate4e_scalar_vs_vector_bitexact(repo, cc, args.real_raw_dir)
    gate4f_wave8_job_pool_svm_diag_json(repo, cc)
    gate4g_wave9_50k_fuzz_and_burst_steadystate(repo, cc)
    gate4h_wave10_malformed_shm_fuzz_and_afunix_diag_cli(repo, cc)
    gate4i_wave11_dual_compiler_4t_tsan(repo, cc)
    gate4j_wave12_high_contrast_text_deghost_hdr(repo, cc)
    gate4k_wave14_stock_so_default_and_elf_closure(repo, cc)
    gate4l_wave15_stock_so_hardening_and_tsan(repo, cc)
    gate5_cross_compile_dual_arch(repo)
    print("TEST_CAM_M3_M4_FUSION_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
