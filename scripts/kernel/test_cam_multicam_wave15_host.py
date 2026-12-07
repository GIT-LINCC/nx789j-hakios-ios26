#!/usr/bin/env python3
"""Wave 15 Host Verification Suite for NX789J Multi-Cam / Front UDC Stock Bridge / OTP-CCM / Memory:
  Gate 1 : Static pure-LF / UTF-8 / Stock-First contract & hygiene check.
  Gate 2 : Dual-compiler (clang + gcc) strict -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan:
             - 2A: Front UDC (OV16A1Q) Stock libdehaze_nvx.so bridge: FourCC 420f/420v gate &
                   P010/BGRA fail-closed, ROI rotation/turned/mirror_x -> even 4:2:0 pixels,
                   padded stride canary protection, Y/UV overlap rejection, contradictory RPC
                   flags fail-closed (-7).
             - 2B: Rapid cross-sensor switching (0.5x OV50D40 <-> 1x OV50E40 <-> 2x ISZ <->
                   Front UDC OV16A1Q <-> Macro OV02F10): OTP-normalized CCT, stale-CCT guard,
                   OTP-aware zoom controller, stateful cam_multicam_sync epoch stale-metadata
                   rejection, cross-sensor CCM/LSC invalidation vs 1x<->2x ISZ smooth CCM ramp,
                   and atomic isp_reset_cross_sensor_color_state().
             - 2C: Portrait 12MP staged peak memory (<16 MiB) & 0-live-byte telemetry,
                   ZSL total-ring Jetsam budget oldest-slot eviction & dynamic trim,
                   Panorama cam_pano_abort() & empty-finish immediate canvas reclamation (0 B).
  Gate 3 : Dual-compiler (clang + gcc) ThreadSanitizer (TSan) concurrency stress (setarch -R)
           covering UDC Stock bridge + preview/still serialized Portrait renders + mem telemetry.
  Gate 4 : Real iOS arm64e cross-compile gate (clang-24 --target=arm64e-apple-ios26.0 -Werror)
           for camera_isp.c, camera_m3.c, camera_portrait.c + 0 PrivateFrameworks audit.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARM64E_CLANG = Path("/opt/unixnu-linux/llvm/bin/clang-24")
IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")


def run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        print(f"CMD FAILED (rc={res.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if res.stdout:
            print(res.stdout, file=sys.stderr)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        raise AssertionError(f"Command failed with rc={res.returncode}: {cmd[0]}")
    return res


def find_host_compilers() -> list[str]:
    found: list[str] = []
    for group in (("clang-18", "clang"), ("gcc",)):
        for cand in group:
            p = shutil.which(cand)
            if p:
                found.append(p)
                break
    assert found, "No host C compiler (clang/gcc) found"
    return found


def gate1_static_checks() -> None:
    print("=== Gate 1: Wave 15 Static LF/UTF-8 & Stock-First Contract Checks ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "scripts/kernel/test_cam_multicam_wave15_host.py",
    ]
    for rel in rel_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {rel}"

    isp_h = (ROOT / "userland/camera_isp.h").read_text("utf-8")
    for tok in (
        "ISP_UDC_FOURCC_420F",
        "ISP_UDC_FOURCC_420V",
        "isp_udc_stock_validate_nv12_format(",
        "isp_udc_stock_transform_norm_roi(",
        "isp_reset_cross_sensor_color_state(",
    ):
        assert tok in isp_h, f"Missing Wave 15 token in camera_isp.h: {tok}"

    m3_h = (ROOT / "userland/camera_m3.h").read_text("utf-8")
    for tok in (
        "CAM_ZSL_DEFAULT_RING_BUDGET",
        "cam_zsl_ring_set_budget(",
        "cam_zoom_ctrl_set_sensor_otp(",
        "cam_sensor_estimate_cct_from_wb_otp(",
        "struct cam_multicam_sync",
        "cam_multicam_sync_switch(",
        "cam_pano_resident_bytes(",
    ):
        assert tok in m3_h, f"Missing Wave 15 token in camera_m3.h: {tok}"

    port_h = (ROOT / "userland/camera_portrait.h").read_text("utf-8")
    for tok in (
        "struct camera_portrait_mem_stats",
        "camera_portrait_get_mem_stats(",
        "camera_portrait_reset_mem_stats(",
    ):
        assert tok in port_h, f"Missing Wave 15 token in camera_portrait.h: {tok}"

    port_c = (ROOT / "userland/camera_portrait.c").read_text("utf-8")
    assert port_c.count("defined(__aarch64__)") == 1, "camera_portrait.c must route NEON via CAM_PORTRAIT_NEON"
    print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0) & Wave 15 contracts verified")


GATE2_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp.h"
#include "camera_m3.h"
#include "camera_portrait.h"

struct w15_udc_mock {
	uint32_t rpc_calls;
	uint32_t plane_calls;
	uint32_t contig_calls;
	uint32_t log_calls;
	int32_t  rpc_ret;
	uint32_t rpc_flags;
	int32_t  last_roi[4];
};

static struct w15_udc_mock g_udc_mock;

static void
w15_log_sink(void *ctx, const char *msg)
{
	struct w15_udc_mock *m = (struct w15_udc_mock *)ctx;
	assert(msg != NULL && msg[0] != '\0');
	if (m != NULL) m->log_calls++;
}

static void
w15_mock_plane_roi(uint8_t *in_y, uint8_t *in_uv, int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_y, uint8_t *out_uv, float sat_max, float roi_reserve, float manual_add)
{
	(void)sat_max; (void)roi_reserve; (void)manual_add;
	g_udc_mock.plane_calls++;
	for (int i = 0; i < 4; i++) g_udc_mock.last_roi[i] = roi4[i];
	size_t ysz = (size_t)width * (size_t)height;
	size_t uvsz = (size_t)width * (size_t)(height / 2);
	for (size_t i = 0; i < ysz; i++) {
		uint32_t v = (uint32_t)in_y[i] + 5u;
		out_y[i] = (v > 255u) ? 255u : (uint8_t)v;
	}
	memcpy(out_uv, in_uv, uvsz);
}

static void
w15_mock_contig_roi(uint8_t *in_nvx, int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_nvx, float sat_max, float roi_reserve, float manual_add)
{
	(void)sat_max; (void)roi_reserve; (void)manual_add;
	g_udc_mock.contig_calls++;
	for (int i = 0; i < 4; i++) g_udc_mock.last_roi[i] = roi4[i];
	size_t ysz = (size_t)width * (size_t)height;
	size_t uvsz = (size_t)width * (size_t)(height / 2);
	for (size_t i = 0; i < ysz; i++) {
		uint32_t v = (uint32_t)in_nvx[i] + 3u;
		out_nvx[i] = (v > 255u) ? 255u : (uint8_t)v;
	}
	memcpy(out_nvx + ysz, in_nvx + ysz, uvsz);
}

static int32_t
w15_mock_rpc(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	struct w15_udc_mock *m = (struct w15_udc_mock *)ctx;
	(void)uv; (void)uv_stride; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add;
	m->rpc_calls++;
	for (int i = 0; i < 4; i++) m->last_roi[i] = roi4[i];
	*out_backend_flags = m->rpc_flags;
	if (m->rpc_ret == 0 && (m->rpc_flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) != 0u &&
	    (m->rpc_flags & (ISP_UDC_BRIDGE_F_FALLBACK_C | ISP_UDC_BRIDGE_F_FAIL_CLOSED)) == 0u) {
		for (uint32_t r = 0u; r < height; r++) {
			uint8_t *yr = y + (size_t)r * y_stride;
			for (uint32_t c = 0u; c < width; c++) {
				yr[c] = (yr[c] <= 250u) ? (uint8_t)(yr[c] + 4u) : 254u;
			}
		}
	}
	return m->rpc_ret;
}

/* ---- 2A: Front UDC (OV16A1Q) Format, ROI Transform, Stride Canary, Overlap & Flag Guard ---- */
static void
test_2a_udc_format_roi_stride_overlap_flags(void)
{
	/* 1. Explicit NV12 FourCC validation vs P010 / BGRA fail-closed rejection */
	bool vr = true;
	assert(isp_udc_stock_validate_nv12_format(ISP_UDC_FOURCC_420F, &vr) && !vr);
	assert(isp_udc_stock_validate_nv12_format(ISP_UDC_FOURCC_420V, &vr) && vr);
	assert(!isp_udc_stock_validate_nv12_format(0x78343230u, &vr)); /* 'x420' P010 video */
	assert(!isp_udc_stock_validate_nv12_format(0x78663230u, &vr)); /* 'xf20' P010 full */
	assert(!isp_udc_stock_validate_nv12_format(0x42475241u, &vr)); /* 'BGRA' */
	assert(!isp_udc_stock_validate_nv12_format(0u, &vr));

	/* 2. Normalized face ROI transform across all 4 rotations + turned + mirror_x */
	int32_t roi[4] = { 0 };
	bool ok = false;

	/* rot=0, upright */
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 0, false, false, 1000u, 800u, roi, &ok);
	assert(ok && roi[0] == 100 && roi[1] == 160 && roi[2] == 400 && roi[3] == 480);

	/* rot=0, selfie horizontal mirror */
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 0, false, true, 1000u, 800u, roi, &ok);
	assert(ok && roi[0] == 600 && roi[1] == 160 && roi[2] == 900 && roi[3] == 480);

	/* rot=180 == (rot=0, turned=true) */
	int32_t roi_t[4] = { 0 };
	bool ok_t = false;
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 180, false, false, 1000u, 800u, roi, &ok);
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 0, true, false, 1000u, 800u, roi_t, &ok_t);
	assert(ok && ok_t && roi[0] == 600 && roi[1] == 320 && roi[2] == 900 && roi[3] == 640);
	assert(memcmp(roi, roi_t, sizeof(roi)) == 0);

	/* rot=90 CW: x' = 1 - y => [0.4, 0.8] -> [400, 800], y' = x => [0.1, 0.4] -> [80, 320] */
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 90, false, false, 1000u, 800u, roi, &ok);
	assert(ok && roi[0] == 400 && roi[1] == 80 && roi[2] == 800 && roi[3] == 320);

	/* rot=270 CW == (rot=90, turned=true): x'=y [200..600], y'=1-x [480..720] */
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 270, false, false, 1000u, 800u, roi, &ok);
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 90, true, false, 1000u, 800u, roi_t, &ok_t);
	assert(ok && ok_t && roi[0] == 200 && roi[1] == 480 && roi[2] == 600 && roi[3] == 720);
	assert(memcmp(roi, roi_t, sizeof(roi)) == 0);

	/* OV16A1Q Front UDC selfie (rot=270 + horizontal mirror_x): x' mirrored to [400..800] */
	isp_udc_stock_transform_norm_roi(0.10f, 0.20f, 0.30f, 0.40f, 270, false, true, 1000u, 800u, roi, &ok);
	assert(ok && roi[0] == 400 && roi[1] == 480 && roi[2] == 800 && roi[3] == 720);
	for (int i = 0; i < 4; i++) assert((roi[i] & 1) == 0);

	/* Degenerate / NaN / zero-area / OOB inputs -> Stock {-1,-1,-1,-1} sentinel */
	isp_udc_stock_transform_norm_roi(NAN, 0.20f, 0.30f, 0.40f, 0, false, false, 1000u, 800u, roi, &ok);
	assert(!ok && roi[0] == -1 && roi[1] == -1 && roi[2] == -1 && roi[3] == -1);
	isp_udc_stock_transform_norm_roi(0.20f, 0.20f, 0.0f, 0.40f, 0, false, false, 1000u, 800u, roi, &ok);
	assert(!ok && roi[0] == -1 && roi[3] == -1);
	isp_udc_stock_transform_norm_roi(1.20f, 0.20f, 0.30f, 0.40f, 0, false, false, 1000u, 800u, roi, &ok);
	assert(!ok && roi[0] == -1 && roi[3] == -1);

	/* 3. End-to-end isp_udc_stock_dehaze_nv12() format, padding canary, overlap & flag gates */
	memset(&g_udc_mock, 0, sizeof(g_udc_mock));
	isp_udc_stock_bridge_reset_stats();
	const uint32_t W = 64u, H = 48u;
	const size_t YS = 128u, UVS = 128u;
	uint8_t *y = malloc(YS * H);
	uint8_t *uv = malloc(UVS * (H / 2u));
	assert(y && uv);
	for (uint32_t r = 0u; r < H; r++) {
		memset(y + r * YS, 120, W);
		y[r * YS + 0u] = 4u;
		y[r * YS + W - 1u] = 250u;
		memset(y + r * YS + W, 0xA5, YS - W);
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		memset(uv + r * UVS, 128, W);
		uv[r * UVS + 0u] = 4u;
		uv[r * UVS + W - 1u] = 252u;
		memset(uv + r * UVS + W, 0x5A, UVS - W);
	}

	struct isp_udc_stock_bridge_ops ops_plane;
	memset(&ops_plane, 0, sizeof(ops_plane));
	ops_plane.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops_plane.nvx_plane_with_roi = w15_mock_plane_roi;
	ops_plane.log_fn = w15_log_sink;
	ops_plane.log_ctx = &g_udc_mock;

	/* Reject P010 ('x420') fail-closed without mutating buffers */
	struct isp_udc_stock_bridge_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FULL;
	cfg.pixel_format = 0x78343230u; /* P010 */
	struct isp_udc_stock_bridge_result res;
	assert(!isp_udc_stock_dehaze_nv12(&ops_plane, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_INVALID);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert(y[1] == 120u && g_udc_mock.plane_calls == 0u);

	/* Explicit FourCC '420v' enforces legal range even when legacy video_range=false + transformed ROI + canary */
	cfg.pixel_format = ISP_UDC_FOURCC_420V;
	cfg.video_range = false;
	isp_udc_stock_transform_norm_roi(0.25f, 0.25f, 0.50f, 0.50f, 270, false, true, W, H, cfg.roi, &cfg.has_roi);
	assert(cfg.has_roi);
	assert(isp_udc_stock_dehaze_nv12(&ops_plane, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_OK);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_VIDEO_RANGE) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_ROI) != 0u);
	assert(g_udc_mock.last_roi[0] == cfg.roi[0] && g_udc_mock.last_roi[2] == cfg.roi[2]);
	for (uint32_t r = 0u; r < H; r++) {
		assert(y[r * YS + 0u] == 16u && y[r * YS + 1u] == 125u && y[r * YS + W - 1u] == 235u);
		for (size_t c = W; c < YS; c++) assert(y[r * YS + c] == 0xA5u);
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		assert(uv[r * UVS + 0u] == 16u && uv[r * UVS + W - 1u] == 240u);
		for (size_t c = W; c < UVS; c++) assert(uv[r * UVS + c] == 0x5Au);
	}

	/* Overlapping Y and UV planes rejected fail-closed */
	uint8_t *ov_buf = calloc(1u, W * H + W * (H / 2u));
	assert(ov_buf != NULL);
	memset(ov_buf, 90, W * H + W * (H / 2u));
	cfg.pixel_format = ISP_UDC_FOURCC_420F;
	assert(!isp_udc_stock_dehaze_nv12(&ops_plane, &cfg, NULL, NULL,
	    ov_buf, W, ov_buf + 32u, W, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_INVALID);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert(ov_buf[0] == 90u);

	/* Contiguous tight NV12 (uv == y + W*H) accepted zero-copy on direct contig ABI */
	struct isp_udc_stock_bridge_ops ops_contig;
	memset(&ops_contig, 0, sizeof(ops_contig));
	ops_contig.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops_contig.nvx_with_roi = w15_mock_contig_roi;
	ops_contig.log_fn = w15_log_sink;
	ops_contig.log_ctx = &g_udc_mock;
	assert(isp_udc_stock_dehaze_nv12(&ops_contig, &cfg, NULL, NULL,
	    ov_buf, W, ov_buf + (size_t)W * H, W, W, H, &res));
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) == 0u);
	assert(ov_buf[0] == 93u && g_udc_mock.contig_calls == 1u);
	free(ov_buf);

	/* Contradictory RPC backend flags (USED_STOCK_SO | FALLBACK_C or FAIL_CLOSED) rejected with -7 */
	struct isp_udc_stock_bridge_ops ops_rpc;
	memset(&ops_rpc, 0, sizeof(ops_rpc));
	ops_rpc.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops_rpc.rpc_dehaze_nv12 = w15_mock_rpc;
	ops_rpc.backend_ctx = &g_udc_mock;
	ops_rpc.log_fn = w15_log_sink;
	ops_rpc.log_ctx = &g_udc_mock;

	g_udc_mock.rpc_ret = 0;
	g_udc_mock.rpc_flags = ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_FALLBACK_C;
	assert(!isp_udc_stock_dehaze_nv12(&ops_rpc, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_ABI_FLAG);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u);

	g_udc_mock.rpc_flags = ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_FAIL_CLOSED;
	assert(!isp_udc_stock_dehaze_nv12(&ops_rpc, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_ABI_FLAG);

	/* Valid RPC on padded stride reports REPACKED | RPC_BACKEND | USED_STOCK_SO and preserves canary */
	g_udc_mock.rpc_flags = ISP_UDC_BRIDGE_F_USED_STOCK_SO;
	assert(isp_udc_stock_dehaze_nv12(&ops_rpc, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert((res.flags & (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND | ISP_UDC_BRIDGE_F_REPACKED)) ==
	    (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND | ISP_UDC_BRIDGE_F_REPACKED));
	for (uint32_t r = 0u; r < H; r++) {
		for (size_t c = W; c < YS; c++) assert(y[r * YS + c] == 0xA5u);
	}

	free(y);
	free(uv);
	printf("  [2A] Front UDC FourCC/ROI-transform/stride-canary/overlap/flag-guard PASS\n");
}

/* ---- 2B: Rapid Cross-Sensor Switching OTP/CCM/AWB/Stale-Epoch & ISP Reset ---- */
static void
test_2b_rapid_multicam_otp_ccm_sync(void)
{
	/* Distinct factory EEPROM OTP offsets across all 4 NX789J sensors */
	struct cam_sensor_otp_cal otp_macro = { true, 635u, 725u, 613u, 744u };
	struct cam_sensor_otp_cal otp_wide  = { true, 380u, 530u, 446u, 465u }; /* skewed unit R/G & B/G */
	struct cam_sensor_otp_cal otp_udc   = { true, 630u, 398u, 661u, 376u };
	struct cam_sensor_otp_cal otp_uw    = { true, 558u, 682u, 524u, 709u };

	/* 1. OTP-normalized CCT estimation recovers true 5000K D50 despite skewed unit module OTP */
	float rg50 = 0.0f, bg50 = 0.0f;
	assert(cam_sensor_golden_ref_at_cct(1u, 5000.0f, &rg50, &bg50));
	float r_rat = (float)otp_wide.awb_rg / (float)otp_wide.awb_gold_rg;
	float b_rat = (float)otp_wide.awb_bg / (float)otp_wide.awb_gold_bg;
	float wb_wide_unit_d50[3] = { (1.0f / rg50) / r_rat, 1.0f, (1.0f / bg50) / b_rat };
	float cct_raw = cam_sensor_estimate_cct_from_wb(1u, wb_wide_unit_d50);
	float cct_otp = cam_sensor_estimate_cct_from_wb_otp(1u, wb_wide_unit_d50, &otp_wide);
	assert(fabsf(cct_raw - 5000.0f) > 500.0f); /* raw non-OTP estimate is skewed! */
	assert(fabsf(cct_otp - 5000.0f) < 30.0f);  /* OTP-normalized recovers exact 5000K! */

	/* 2. Stale-CCT guard in cam_warm_handoff_transfer_ex: 6500K hint in 2856K room reconciled! */
	float rg28 = 0.0f, bg28 = 0.0f;
	assert(cam_sensor_golden_ref_at_cct(1u, 2856.0f, &rg28, &bg28));
	float wb_wide_2856[3] = { (1.0f / rg28) / r_rat, 1.0f, (1.0f / bg28) / b_rat };
	struct cam_warm_handoff_ex_in hi;
	struct cam_warm_handoff_ex_out ho;
	memset(&hi, 0, sizeof(hi));
	hi.base.src_sensor = 1u;
	hi.base.dst_sensor = 3u;
	hi.base.src_exp_ns = 16000000ULL;
	hi.base.src_gain_x = 2.0f;
	memcpy(hi.base.src_wb, wb_wide_2856, sizeof(wb_wide_2856));
	hi.base.src_lux = 320.0f;
	hi.base.src_cct = 6500.0f; /* stale daylight hint inside tungsten room! */
	hi.base.src_drc = 1.25f;
	hi.src_otp = otp_wide;
	hi.dst_otp = otp_uw;
	assert(cam_warm_handoff_transfer_ex(&hi, &ho));
	assert(ho.base.dst_cct < 3600.0f && ho.base.dst_cct > 2600.0f);

	/* 3. OTP-aware cam_zoom_ctrl_step_spectral (0.5x UW <-> 1x Wide) */
	struct cam_zoom_ctrl zc;
	cam_zoom_ctrl_init(&zc, 3u);
	cam_zoom_ctrl_set_sensor_otp(&zc, 3u, &otp_uw);
	cam_zoom_ctrl_set_sensor_otp(&zc, 1u, &otp_wide);
	float uw_rg50 = 0.0f, uw_bg50 = 0.0f;
	assert(cam_sensor_golden_ref_at_cct(3u, 5000.0f, &uw_rg50, &uw_bg50));
	float uw_r_rat = (float)otp_uw.awb_rg / (float)otp_uw.awb_gold_rg;
	float uw_b_rat = (float)otp_uw.awb_bg / (float)otp_uw.awb_gold_bg;
	float wb_uw_unit_d50[3] = { (1.0f / uw_rg50) / uw_r_rat, 1.0f, (1.0f / uw_bg50) / uw_b_rat };
	float exp_wide_wb[3] = { 0 };
	assert(cam_convert_wb_cross_sensor_otp(3u, 1u, 5000.0f, wb_uw_unit_d50, &otp_uw, &otp_wide, exp_wide_wb));
	struct cam_zoom_decision dec;
	cam_zoom_ctrl_step_spectral(&zc, 0.50f, 1000ULL, 220.0f, 5000.0f, wb_uw_unit_d50, 1.15f, &dec);
	cam_zoom_ctrl_step_spectral(&zc, 1.05f, 1500ULL, 220.0f, 5000.0f, wb_uw_unit_d50, 1.15f, &dec);
	assert(dec.sensor_switched && dec.active_sensor == 1u);
	assert(fabsf(dec.smooth_wb[0] - exp_wide_wb[0]) < 0.01f);
	assert(fabsf(dec.smooth_wb[2] - exp_wide_wb[2]) < 0.01f);
	assert(fabsf(dec.smooth_wb[0] - wb_wide_unit_d50[0]) < 0.02f);
	assert(fabsf(dec.smooth_wb[2] - wb_wide_unit_d50[2]) < 0.02f);

	/* 4. Full 4-sensor + 2x ISZ rapid continuous switching through cam_multicam_sync + ISP reset */
	const float ccm_uw[9]    = { 1.65f, -0.45f, -0.20f, -0.15f, 1.30f, -0.15f,  0.04f, -0.54f, 1.50f };
	const float ccm_wide[9]  = { 1.92f, -0.70f, -0.22f, -0.18f, 1.36f, -0.18f,  0.05f, -0.82f, 1.77f };
	const float ccm_udc[9]   = { 1.55f, -0.38f, -0.17f, -0.12f, 1.24f, -0.12f,  0.02f, -0.46f, 1.44f };
	const float ccm_macro[9] = { 1.48f, -0.32f, -0.16f, -0.10f, 1.20f, -0.10f,  0.01f, -0.41f, 1.40f };

	struct cam_multicam_sync ms;
	cam_multicam_sync_init(&ms, 3u, false);
	cam_multicam_sync_set_otp(&ms, 0u, &otp_macro);
	cam_multicam_sync_set_otp(&ms, 1u, &otp_wide);
	cam_multicam_sync_set_otp(&ms, 2u, &otp_udc);
	cam_multicam_sync_set_otp(&ms, 3u, &otp_uw);
	assert(cam_multicam_sync_set_sensor_ccm(&ms, 0u, ccm_macro));
	assert(cam_multicam_sync_set_sensor_ccm(&ms, 1u, ccm_wide));
	assert(cam_multicam_sync_set_sensor_ccm(&ms, 2u, ccm_udc));
	assert(cam_multicam_sync_set_sensor_ccm(&ms, 3u, ccm_uw));

	/* Seed live UW frame at epoch 1 */
	assert(cam_multicam_sync_update_live(&ms, 1ULL, 3u, 12000000ULL, 2.5f,
	    wb_uw_unit_d50, 210.0f, 5000.0f, 1.20f, ccm_uw));

	/* Cycle: 0.5x(s3) -> 1x(s1) -> 2x ISZ(s1) -> Front UDC(s2) -> Macro(s0) -> 0.5x(s3) */
	struct cam_multicam_switch_out sw;
	assert(cam_multicam_sync_switch(&ms, 1u, false, &sw));
	assert(sw.switch_epoch == 2ULL && sw.handoff.base.cross_sensor && sw.handoff.dst_ccm_invalidated);
	assert(sw.lsc_invalidated && sw.awb_reanchor_required && sw.handoff.dst_exp_delay_frames == 2u);
	assert(fabsf(sw.handoff.base.dst_wb[0] - wb_wide_unit_d50[0]) < 0.02f);
	assert(fabsf(sw.dst_ccm[0] - ccm_wide[0]) < 1e-4f);

	/* Stale epoch=1 UW metadata arriving late MUST be rejected! */
	assert(!cam_multicam_sync_meta_matches(&ms, 1ULL, 3u));
	assert(!cam_multicam_sync_update_live(&ms, 1ULL, 3u, 15000000ULL, 4.0f,
	    wb_uw_unit_d50, 400.0f, 2900.0f, 1.80f, ccm_uw));
	assert(ms.stale_meta_rejected == 1u);
	/* Wrong sensor with current epoch MUST also be rejected! */
	assert(!cam_multicam_sync_update_live(&ms, 2ULL, 3u, 15000000ULL, 4.0f,
	    wb_uw_unit_d50, 400.0f, 2900.0f, 1.80f, ccm_uw));
	assert(ms.stale_meta_rejected == 2u);

	/* 1x -> 2x ISZ: same sensor, smooth 4-frame CCM ramp, ev_ratio = 1.12, no LSC invalidation */
	assert(cam_multicam_sync_switch(&ms, 1u, true, &sw));
	assert(sw.switch_epoch == 3ULL && !sw.handoff.base.cross_sensor && !sw.handoff.dst_ccm_invalidated);
	assert(!sw.lsc_invalidated && !sw.awb_reanchor_required);
	assert(fabsf(sw.handoff.base.ev_ratio - CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO) < 1e-4f);
	float step_ccm[9] = { 0 };
	for (uint32_t k = 0u; k < CAM_ZOOM_ISZ_TRANSITION_FRAMES; k++) {
		assert(cam_multicam_sync_step_ccm(&ms, step_ccm));
		for (int r = 0; r < 3; r++) {
			float rs = step_ccm[r * 3 + 0] + step_ccm[r * 3 + 1] + step_ccm[r * 3 + 2];
			assert(fabsf(rs - 1.0f) < 1e-4f);
		}
	}
	assert(!cam_multicam_sync_step_ccm(&ms, step_ccm)); /* steady state */

	/* 2x ISZ(s1) -> Front UDC(s2) -> Macro(s0) -> 0.5x UW(s3) full round-trip */
	assert(cam_multicam_sync_switch(&ms, 2u, false, &sw));
	assert(sw.switch_epoch == 4ULL && sw.handoff.dst_exp_delay_frames == 2u && sw.lsc_invalidated);
	assert(fabsf(sw.dst_ccm[0] - ccm_udc[0]) < 1e-4f);

	assert(cam_multicam_sync_switch(&ms, 0u, false, &sw));
	assert(sw.switch_epoch == 5ULL && sw.handoff.dst_exp_delay_frames == 1u && sw.lsc_invalidated);
	assert(fabsf(sw.dst_ccm[0] - ccm_macro[0]) < 1e-4f);

	assert(cam_multicam_sync_switch(&ms, 3u, false, &sw));
	assert(sw.switch_epoch == 6ULL && sw.handoff.dst_exp_delay_frames == 2u && sw.lsc_invalidated);
	assert(fabsf(sw.handoff.base.dst_wb[0] - wb_uw_unit_d50[0]) / wb_uw_unit_d50[0] < 0.005f);
	assert(fabsf(sw.handoff.base.dst_wb[2] - wb_uw_unit_d50[2]) / wb_uw_unit_d50[2] < 0.005f);
	assert(ms.switch_count == 5u);

	/* 5. Atomic isp_reset_cross_sensor_color_state() clears stale LSC/AE/AWB and sets WB/CCM/DRC */
	struct isp isp;
	isp_init(&isp);
	isp.lsc.on = true;
	isp.ae_wait = 4u;
	isp.ae_settle = 2u;
	isp.ae_steps = 12u;
	isp.awb_frames = 30u;
	assert(isp_reset_cross_sensor_color_state(&isp, sw.handoff.base.dst_wb, sw.dst_ccm, 1.35f, true));
	assert(!isp.lsc.on && isp.ae_wait == 0u && isp.ae_settle == 0u && isp.ae_steps == 0u && isp.awb_frames == 0u);
	assert(fabsf(isp.wb[0] - sw.handoff.base.dst_wb[0]) < 1e-4f);
	assert(fabsf(isp.wb[2] - sw.handoff.base.dst_wb[2]) < 1e-4f);
	assert(fabsf(isp.ccm[0][0] - ccm_uw[0]) < 1e-4f);
	assert(fabsf(isp.drc - 1.35f) < 1e-4f);
	/* NaN WB rejected without corrupting valid ISP state */
	float bad_wb[3] = { NAN, 1.0f, 1.5f };
	assert(!isp_reset_cross_sensor_color_state(&isp, bad_wb, sw.dst_ccm, 1.35f, true));
	assert(isfinite(isp.wb[0]) && fabsf(isp.wb[0] - sw.handoff.base.dst_wb[0]) < 1e-4f);
	isp_destroy(&isp);

	printf("  [2B] Rapid 4-sensor+ISZ OTP/CCM/AWB sync, stale-epoch & ISP reset PASS\n");
}

/* ---- 2C: Portrait 12MP Peak RAM, ZSL Ring Jetsam Cap & Panorama Abort Reclamation ---- */
static void
test_2c_portrait_zsl_pano_memory_and_cleanup(void)
{
	/* 1. Portrait 12MP (4096x3072) staged peak memory (<16 MiB) & 0-live-byte telemetry */
	camera_portrait_release_resources();
	camera_portrait_reset_mem_stats();
	const uint32_t PW = 4096u, PH = 3072u;
	const uint32_t MW = 128u, MH = 96u;
	uint8_t *py = malloc((size_t)PW * PH);
	uint8_t *puv = malloc((size_t)PW * (PH / 2u));
	uint8_t *pmask = calloc(1u, (size_t)MW * MH);
	assert(py && puv && pmask);
	memset(py, 96, (size_t)PW * PH);
	memset(puv, 128, (size_t)PW * (PH / 2u));
	for (uint32_t r = 16u; r < 80u; r++) {
		for (uint32_t c = 36u; c < 92u; c++) {
			pmask[r * MW + c] = 255u;
		}
	}
	assert(camera_portrait_apply_with_mask_nv12(py, PW, puv, PW, PW, PH,
	    pmask, MW, MH, 0.5f, 0.5f, 0.85f, true));
	struct camera_portrait_mem_stats mstat;
	camera_portrait_get_mem_stats(&mstat);
	assert(mstat.live_bytes == 0ULL);
	assert(mstat.active_renders == 0u);
	assert(mstat.alloc_calls > 0ULL && mstat.alloc_calls == mstat.free_calls);
	assert(mstat.peak_bytes > 4ULL * 1024ULL * 1024ULL &&
	       mstat.peak_bytes < 16ULL * 1024ULL * 1024ULL);

	/* Abnormal / invalid args leave live_bytes == 0 & active_renders == 0 */
	assert(!camera_portrait_apply_with_mask_nv12(NULL, PW, puv, PW, PW, PH, pmask, MW, MH, 0.5f, 0.5f, 0.8f, true));
	assert(!camera_portrait_apply_with_mask_nv12(py, PW, puv, PW, 20000u, 15000u, pmask, MW, MH, 0.5f, 0.5f, 0.8f, true));
	assert(!camera_portrait_apply_with_mask_nv12(py, PW, puv, PW, PW, PH, pmask, MW, MH, 0.5f, 0.5f, NAN, true));
	camera_portrait_get_mem_stats(&mstat);
	assert(mstat.live_bytes == 0ULL && mstat.active_renders == 0u);

	/* Geodesic full pipeline on 320x240 also returns to exact live_bytes == 0 */
	const uint32_t GW = 320u, GH = 240u;
	uint8_t *gy = malloc((size_t)GW * GH);
	uint8_t *guv = malloc((size_t)GW * (GH / 2u));
	assert(gy && guv);
	memset(gy, 40, (size_t)GW * GH);
	memset(guv, 128, (size_t)GW * (GH / 2u));
	for (uint32_t r = 60u; r < 180u; r++) {
		for (uint32_t c = 100u; c < 220u; c++) gy[r * GW + c] = 200u;
	}
	assert(camera_portrait_apply_nv12(gy, GW, guv, GW, GW, GH, 0.5f, 0.5f, 0.80f));
	camera_portrait_get_mem_stats(&mstat);
	assert(mstat.live_bytes == 0ULL && mstat.active_renders == 0u);
	free(gy);
	free(guv);

	/* 2. ZSL Ring total Jetsam budget (48 MiB) oldest-slot eviction & dynamic lower */
	struct cam_zsl_ring ring;
	cam_zsl_ring_init(&ring);
	const size_t budget48 = 48ULL * 1024ULL * 1024ULL;
	cam_zsl_ring_set_budget(&ring, budget48);
	struct cam_zsl_meta zm;
	memset(&zm, 0, sizeof(zm));
	zm.sensor = 1u;
	zm.width = PW;
	zm.height = PH; /* 18 MiB NV12 per frame */
	zm.af_settled = true;
	zm.ae_settled = true;
	zm.af_sharpness = 0.85f;
	for (uint32_t seq = 1u; seq <= 6u; seq++) {
		zm.sequence = seq;
		zm.pts_ns = (uint64_t)seq * 33333333ULL;
		assert(cam_zsl_ring_push(&ring, &zm, py, PW, puv, PW));
		assert(cam_zsl_ring_resident_bytes(&ring) <= budget48);
	}
	assert(ring.count == 2u);
	assert(ring.budget_evictions >= 4u);
	int bidx[CAM_ZSL_RING_CAP];
	uint32_t nb = cam_zsl_ring_extract_burst(&ring, 6ULL * 33333333ULL, 8u, false, false, bidx, NULL);
	assert(nb == 2u);
	assert(ring.slots[bidx[0]].meta.sequence == 5ULL);
	assert(ring.slots[bidx[1]].meta.sequence == 6ULL);

	/* Dynamically tightening budget on Jetsam pressure immediately evicts oldest frame */
	cam_zsl_ring_set_budget(&ring, 20ULL * 1024ULL * 1024ULL);
	assert(cam_zsl_ring_resident_bytes(&ring) <= 20ULL * 1024ULL * 1024ULL);
	assert(ring.count == 1u);
	/* Frame exceeding total ring budget is rejected cleanly */
	cam_zsl_ring_set_budget(&ring, 10ULL * 1024ULL * 1024ULL);
	assert(cam_zsl_ring_resident_bytes(&ring) == 0u && ring.count == 0u);
	zm.sequence = 7u;
	assert(!cam_zsl_ring_push(&ring, &zm, py, PW, puv, PW));
	cam_zsl_ring_destroy(&ring);
	free(py);
	free(puv);
	free(pmask);

	/* 3. Panorama cam_pano_abort() & empty cam_pano_finish() immediate canvas reclamation */
	const uint32_t FW = 1920u, FH = 1080u;
	uint8_t *fy = calloc(1u, (size_t)FW * FH);
	uint8_t *fuv = calloc(1u, (size_t)FW * (FH / 2u));
	assert(fy && fuv);
	struct cam_pano_ctx pano;
	cam_pano_init(&pano);
	assert(cam_pano_start(&pano, FW, FH, 70.0f, 4096u, 240.0f));
	size_t pano_rss = cam_pano_resident_bytes(&pano);
	assert(pano_rss > 4ULL * 1024ULL * 1024ULL);

	struct cam_gyro_sample g = { 0 };
	struct cam_pano_step_out pst;
	assert(cam_pano_feed_frame(&pano, 1000000000ULL, &g, fy, FW, fuv, FW, &pst));
	cam_pano_abort(&pano);
	assert(pano.state == CAM_PANO_ABORTED);
	assert(pano.canvas_y == NULL && pano.canvas_uv == NULL);
	assert(cam_pano_resident_bytes(&pano) == 0u);

	/* Empty finish (0 frames fed) must also reclaim canvas immediately */
	assert(cam_pano_start(&pano, FW, FH, 70.0f, 4096u, 240.0f));
	assert(cam_pano_resident_bytes(&pano) == pano_rss);
	assert(!cam_pano_finish(&pano));
	assert(pano.state == CAM_PANO_ABORTED && cam_pano_resident_bytes(&pano) == 0u);

	/* Normal finish + zero-copy export leaves 0 resident bytes in ctx */
	assert(cam_pano_start(&pano, 320u, 240u, 70.0f, 1024u, 240.0f));
	g.wy_rad_s = 0.50f;
	for (int k = 0; k < 8; k++) {
		assert(cam_pano_feed_frame(&pano, 2000000000ULL + (uint64_t)k * 33333333ULL,
		    &g, fy, 320u, fuv, 320u, &pst));
	}
	assert(cam_pano_finish(&pano));
	uint8_t *ey = NULL, *euv = NULL;
	uint32_t ew = 0u, eh = 0u;
	assert(cam_pano_export_nv12_and_release(&pano, &ey, &euv, &ew, &eh));
	assert(cam_pano_resident_bytes(&pano) == 0u && ew >= 64u && eh >= 120u);
	free(ey);
	free(euv);
	cam_pano_destroy(&pano);
	free(fy);
	free(fuv);

	printf("  [2C] Portrait 12MP peak=%.2f MiB (live=0), ZSL 48MiB cap & Pano abort 0B PASS\n",
	    (double)mstat.peak_bytes / (1024.0 * 1024.0));
}

int
main(void)
{
	test_2a_udc_format_roi_stride_overlap_flags();
	test_2b_rapid_multicam_otp_ccm_sync();
	test_2c_portrait_zsl_pano_memory_and_cleanup();
	printf("ALL WAVE 15 GATE 2 TESTS PASSED\n");
	return 0;
}
'''


GATE3_TSAN_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp.h"
#include "camera_portrait.h"

static int32_t
tsan_rpc_fn(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	(void)ctx; (void)uv; (void)uv_stride; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add; (void)roi4;
	if (width > 0u && height > 0u && y != NULL && y_stride >= width) {
		y[0] = (uint8_t)((y[0] + 1u) & 0xFFu);
	}
	return isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, false, out_backend_flags);
}

static void *
tsan_udc_worker(void *arg)
{
	int id = *(int *)arg;
	const uint32_t W = 64u, H = 48u;
	uint8_t *y = calloc(1u, (size_t)W * H);
	uint8_t *uv = calloc(1u, (size_t)W * (H / 2u));
	assert(y && uv);
	for (int it = 0; it < 20; it++) {
		struct isp_udc_stock_bridge_cfg cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.preset = (it & 1) ? ISP_UDC_STOCK_PRESET_FAST : ISP_UDC_STOCK_PRESET_FULL;
		cfg.pixel_format = (it & 1) ? ISP_UDC_FOURCC_420V : ISP_UDC_FOURCC_420F;
		isp_udc_stock_transform_norm_roi(0.2f, 0.2f, 0.5f, 0.5f, (it % 4) * 90,
		    (id & 1) != 0, true, W, H, cfg.roi, &cfg.has_roi);
		struct isp_udc_stock_bridge_result res;
		assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, W, uv, W, W, H, &res));
		assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		struct isp_udc_stock_bridge_stats st;
		isp_udc_stock_bridge_get_stats(&st);
		assert(st.stock_so_ok >= 1u);
	}
	free(y);
	free(uv);
	return NULL;
}

static void *
tsan_portrait_worker(void *arg)
{
	int id = *(int *)arg;
	/* Alternate preview (64x48) and >2.5MP serialized still (2048x1280) + release_resources + mem_stats */
	const uint32_t PW = 64u, PH = 48u;
	uint8_t *py = calloc(1u, (size_t)PW * PH);
	uint8_t *puv = calloc(1u, (size_t)PW * (PH / 2u));
	uint8_t *pmask = calloc(1u, 32u * 24u);
	assert(py && puv && pmask);
	memset(pmask + 8u * 32u + 8u, 255, 16u);

	const uint32_t SW = 2048u, SH = 1280u; /* 2.62 MP > 2.5 MP still lock threshold */
	uint8_t *sy = calloc(1u, (size_t)SW * SH);
	uint8_t *suv = calloc(1u, (size_t)SW * (SH / 2u));
	assert(sy && suv);

	for (int it = 0; it < 6; it++) {
		assert(camera_portrait_apply_with_mask_nv12(py, PW, puv, PW, PW, PH,
		    pmask, 32u, 24u, 0.5f, 0.5f, 0.7f, true));
		if ((it % 3) == 0) {
			assert(camera_portrait_apply_with_mask_nv12(sy, SW, suv, SW, SW, SH,
			    pmask, 32u, 24u, 0.5f, 0.5f, 0.7f, false));
		}
		if (((it + id) % 4) == 0) {
			camera_portrait_release_resources();
		}
		struct camera_portrait_mem_stats ms;
		camera_portrait_get_mem_stats(&ms);
		assert(ms.peak_bytes > 0ULL);
	}

	free(py); free(puv); free(pmask);
	free(sy); free(suv);
	return NULL;
}

int
main(void)
{
	camera_portrait_set_threads(2u);
	camera_portrait_reset_mem_stats();
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(tsan_rpc_fn, NULL, NULL, NULL));

	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	assert(pthread_create(&th[0], NULL, tsan_udc_worker, &ids[0]) == 0);
	assert(pthread_create(&th[1], NULL, tsan_udc_worker, &ids[1]) == 0);
	assert(pthread_create(&th[2], NULL, tsan_portrait_worker, &ids[2]) == 0);
	assert(pthread_create(&th[3], NULL, tsan_portrait_worker, &ids[3]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);

	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	camera_portrait_release_resources();
	struct camera_portrait_mem_stats ms;
	camera_portrait_get_mem_stats(&ms);
	assert(ms.live_bytes == 0ULL && ms.active_renders == 0u && ms.peak_bytes > 0ULL);
	printf("ALL WAVE 15 GATE 3 TSAN STRESS TESTS PASSED\n");
	return 0;
}
'''


def make_ioccom_stub(tdir: Path) -> None:
    (tdir / "sys").mkdir(exist_ok=True)
    (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")


def gate2_asan_ubsan(compilers: list[str]) -> None:
    print("=== Gate 2: Dual-Compiler ASan+LSan+UBSan (-std=c11 -O2 -Wall -Wextra -Werror) ===")
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    srcs = [
        str(userland / "camera_isp.c"),
        str(userland / "camera_m3.c"),
        str(userland / "camera_portrait.c"),
    ]
    with tempfile.TemporaryDirectory(prefix="w15_asan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "harness_w15.c"
        harness.write_text(GATE2_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w15_asan_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{tdir}", f"-I{userland}", f"-I{bsd_sys}",
                str(harness), *srcs, "-lm", "-lpthread",
                "-o", str(bin_path),
            ]
            run(cmd)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1:strict_string_checks=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = run([str(bin_path)], env=env).stdout
            assert "ALL WAVE 15 GATE 2 TESTS PASSED" in out
            print(out.strip())
            print(f"  [PASS] Gate 2 ({Path(cc).name}): ASan+LSan+UBSan clean")


def gate3_tsan(compilers: list[str]) -> None:
    print("=== Gate 3: Dual-Compiler ThreadSanitizer (TSan) Stress ===")
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    srcs = [
        str(userland / "camera_isp.c"),
        str(userland / "camera_portrait.c"),
    ]
    setarch = shutil.which("setarch")
    arch = platform.machine() or "x86_64"
    with tempfile.TemporaryDirectory(prefix="w15_tsan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "tsan_w15.c"
        harness.write_text(GATE3_TSAN_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w15_tsan_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{tdir}", f"-I{userland}", f"-I{bsd_sys}",
                str(harness), *srcs, "-lm", "-lpthread",
                "-o", str(bin_path),
            ]
            run(cmd)
            env = dict(os.environ)
            env["TSAN_OPTIONS"] = "halt_on_error=1"
            exec_cmd = [setarch, arch, "-R", str(bin_path)] if setarch else [str(bin_path)]
            out = run(exec_cmd, env=env).stdout
            assert "ALL WAVE 15 GATE 3 TSAN STRESS TESTS PASSED" in out
            print(f"  [PASS] Gate 3 ({Path(cc).name}): TSan 0 data races")


def gate4_arm64e_ios_cross_compile() -> None:
    print("=== Gate 4: Real iOS arm64e Cross-Compile & 0 PrivateFrameworks Audit ===")
    if not ARM64E_CLANG.is_file() or not IOS_SDK.is_dir():
        print("  [SKIP] Gate 4: arm64e clang-24 or iPhoneOS.sdk not present on this host")
        return
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    with tempfile.TemporaryDirectory(prefix="w15_arm64e_") as td:
        for name in ("camera_isp.c", "camera_m3.c", "camera_portrait.c"):
            src = userland / name
            obj = Path(td) / f"{name}.o"
            cmd = [
                str(ARM64E_CLANG),
                "--target=arm64e-apple-ios26.0",
                "-isysroot", str(IOS_SDK),
                "-miphoneos-version-min=26.0",
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{userland}", f"-I{bsd_sys}", "-c", str(src), "-o", str(obj),
            ]
            run(cmd)
            raw = obj.read_bytes()
            assert b"PrivateFrameworks" not in raw, f"PrivateFrameworks ref found in {name}.o"
            print(f"  [PASS] Gate 4: {name} -> arm64e-apple-ios26.0 ({obj.stat().st_size} B, 0 warnings, 0 PrivateFrameworks)")


def main() -> int:
    gate1_static_checks()
    compilers = find_host_compilers()
    gate2_asan_ubsan(compilers)
    gate3_tsan(compilers)
    gate4_arm64e_ios_cross_compile()
    print("=== WAVE 15 HOST VERIFICATION SUITE: ALL GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
