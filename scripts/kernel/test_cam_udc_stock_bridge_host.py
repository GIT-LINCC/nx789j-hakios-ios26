#!/usr/bin/env python3
"""Wave 13 Host Verification Suite for NX789J Multi-Cam / UDC Stock libdehaze_nvx.so Bridge / Portrait:
  Gate 1 : Static LF/UTF-8/hygiene gates + Stock libdehaze_nvx.so ELF symbol verification.
  Gate 2 : Dual-compiler (clang + gcc) strict -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan
           testing REAL userland/camera_isp.c + userland/camera_m3.c + userland/camera_portrait.c:
             - 2A: Stock libdehaze_nvx.so ABI bridge (RPC, plane, contiguous, tight & padded stride,
                   FULL/FAST/custom presets, ROI normalization, 420v legal clamp, silent-downgrade
                   rejection, fail-closed vs explicit logged C fallback, Jetsam cap, stats).
             - 2B: Stock sensormodule exposure delay alignment (OV50E40/OV50D40/OV16A1Q = N+2,
                   OV02F10 = N+1) and isp_ae() readback hold / NaN-NULL safety.
             - 2C: Multi-cam AE/AWB/CCM + factory EEPROM OTP handoff (UW <-> Wide <-> 2x ISZ <-> UDC),
                   cross-sensor CCM invalidation, smooth row-sum CCM blend, isp_tune()/pick()/isp_awb()
                   corrupt-table & NaN guards.
             - 2D: Memory/overflow/Jetsam/NaN boundary hardening across ZSL, Pano, DNG, Zoom,
                   UDC tiled pipelines, and Portrait geodesic/guided/bokeh.
  Gate 3 : Dual-compiler (clang + gcc) ThreadSanitizer (TSan) concurrency stress on
           UDC Stock Bridge (ops registration + dehaze + stats) & Portrait 4T pipelines.
  Gate 4 : Real iOS arm64e cross-compile gate (clang-24 --target=arm64e-apple-ios26.0 -Werror)
           for camera_isp.c, camera_m3.c, camera_portrait.c + 0 PrivateFrameworks audit.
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
STOCK_DEHAZE_CANDIDATES = (
    Path("/root/stock_cam_libs_extra/libdehaze_nvx.so"),
    Path("/root/hakios-nx789j-cammulti/stock_audit/libdehaze_nvx.so"),
)
ARM64E_CLANG = Path("/opt/unixnu-linux/llvm/bin/clang-24")
IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
OTOOL = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool")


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


def gate1_static_and_stock_elf() -> None:
    print("=== Gate 1: Static LF/UTF-8 Hygiene & Stock libdehaze_nvx.so Symbol Contract ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "scripts/kernel/test_cam_udc_stock_bridge_host.py",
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
        'ISP_UDC_STOCK_SYM_NVX_WITH_ROI       "dehaze_for_nvx_with_roi"',
        'ISP_UDC_STOCK_SYM_NVX_PLANE_WITH_ROI "dehaze_for_nvx_plane_with_roi"',
        "ISP_UDC_BRIDGE_F_USED_STOCK_SO       (1u << 3)",
        "ISP_SENSOR_EXP_DELAY_OV16A1Q 2u",
        "ISP_SENSOR_EXP_DELAY_OV02F10 1u",
        "isp_udc_stock_dehaze_nv12(",
    ):
        assert tok in isp_h, f"Missing Stock bridge/delay contract token in camera_isp.h: {tok}"

    port_c = (ROOT / "userland/camera_portrait.c").read_text("utf-8")
    assert port_c.count("defined(__aarch64__)") == 1, "camera_portrait.c must route NEON via CAM_PORTRAIT_NEON"
    assert "if (!(v >= lo)) return lo;" in port_c, "camera_portrait.c clampf_p must be NaN-safe"

    stock_so = next((p for p in STOCK_DEHAZE_CANDIDATES if p.is_file()), None)
    if stock_so is not None and shutil.which("readelf"):
        out = run(["readelf", "-Ws", "--dyn-syms", str(stock_so)]).stdout
        defs = set()
        for ln in out.splitlines():
            cols = ln.split()
            if len(cols) >= 8 and cols[0].endswith(":") and cols[0][:-1].isdigit() and cols[6] != "UND":
                defs.add(cols[7].split("@")[0])
        for sym in ("dehaze_for_nvx_with_roi", "dehaze_for_nvx_plane_with_roi", "dehaze_nvx_cpu_func"):
            assert sym in defs, f"Missing expected Stock symbol {sym} in {stock_so}"
        print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0), Stock ELF {stock_so.name} symbols verified")
    else:
        print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0), Stock ELF check skipped (not on host)")


GATE2_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_camera.h"
#include "camera_isp.h"
#include "camera_m3.h"
#include "camera_portrait.h"

/* ---- Mock genuine Stock libdehaze_nvx.so callbacks & diagnostic sink ---- */

struct mock_stock_state {
	uint32_t plane_calls;
	uint32_t contig_calls;
	uint32_t rpc_calls;
	int32_t  last_w;
	int32_t  last_h;
	int32_t  last_roi[4];
	float    last_sat;
	float    last_roi_res;
	float    last_manual;
	int32_t  rpc_ret;
	uint32_t rpc_flags;
	uint32_t log_count;
	char     last_log[256];
};

static struct mock_stock_state g_mock;

static void
mock_log_sink(void *ctx, const char *msg)
{
	struct mock_stock_state *st = (struct mock_stock_state *)ctx;
	st->log_count++;
	snprintf(st->last_log, sizeof(st->last_log), "%s", msg ? msg : "");
}

static void
mock_nvx_plane_with_roi(uint8_t *in_y, uint8_t *in_uv, int32_t w, int32_t h, int32_t *roi4,
    uint8_t *out_y, uint8_t *out_uv, float sat_max, float roi_reserve, float manual_add)
{
	g_mock.plane_calls++;
	g_mock.last_w = w;
	g_mock.last_h = h;
	memcpy(g_mock.last_roi, roi4, 4u * sizeof(int32_t));
	g_mock.last_sat = sat_max;
	g_mock.last_roi_res = roi_reserve;
	g_mock.last_manual = manual_add;

	size_t yn = (size_t)w * (size_t)h;
	size_t uvn = (size_t)w * (size_t)(h / 2);
	/* Deterministic contrast stretch simulating Stock Halide output (exercises extremes 0 & 255) */
	for (size_t i = 0; i < yn; i++) {
		int v = (int)in_y[i];
		out_y[i] = (uint8_t)((v < 10) ? 4 : ((v > 245) ? 252 : (v + 3)));
	}
	for (size_t i = 0; i < uvn; i++) {
		int v = (int)in_uv[i];
		out_uv[i] = (uint8_t)((v < 12) ? 6 : ((v > 246) ? 250 : v));
	}
}

static void
mock_nvx_with_roi(uint8_t *in_nvx, int32_t w, int32_t h, int32_t *roi4,
    uint8_t *out_nvx, float sat_max, float roi_reserve, float manual_add)
{
	g_mock.contig_calls++;
	g_mock.last_w = w;
	g_mock.last_h = h;
	memcpy(g_mock.last_roi, roi4, 4u * sizeof(int32_t));
	g_mock.last_sat = sat_max;
	g_mock.last_roi_res = roi_reserve;
	g_mock.last_manual = manual_add;

	size_t yn = (size_t)w * (size_t)h;
	size_t uvn = (size_t)w * (size_t)(h / 2);
	for (size_t i = 0; i < yn; i++) {
		out_nvx[i] = (uint8_t)((in_nvx[i] > 250u) ? 255u : (in_nvx[i] + 5u));
	}
	for (size_t i = 0; i < uvn; i++) {
		out_nvx[yn + i] = in_nvx[yn + i];
	}
}

static int32_t
mock_rpc_dehaze(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	struct mock_stock_state *st = (struct mock_stock_state *)ctx;
	(void)preset;
	(void)use_custom;
	st->rpc_calls++;
	st->last_w = (int32_t)width;
	st->last_h = (int32_t)height;
	memcpy(st->last_roi, roi4, 4u * sizeof(int32_t));
	st->last_sat = sat_max;
	st->last_roi_res = roi_reserve;
	st->last_manual = manual_add;
	if (out_backend_flags != NULL) {
		*out_backend_flags = st->rpc_flags;
	}
	if (st->rpc_ret == 0 && (st->rpc_flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) != 0u) {
		for (uint32_t r = 0u; r < height; r++) {
			uint8_t *yr = y + (size_t)r * y_stride;
			for (uint32_t c = 0u; c < width; c++) {
				yr[c] = (uint8_t)((yr[c] > 240u) ? 250u : (yr[c] + 2u));
			}
		}
		(void)uv;
		(void)uv_stride;
	}
	return st->rpc_ret;
}

/* ---- 2A: Stock libdehaze_nvx.so UDC Bridge ---- */
static void
test_2a_udc_stock_bridge(void)
{
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_set_default_ops(NULL));
	memset(&g_mock, 0, sizeof(g_mock));

	/* 1. Verify exact Stock preset values */
	float s = 0.0f, rr = 0.0f, ma = 0.0f;
	isp_udc_stock_preset_params(ISP_UDC_STOCK_PRESET_FULL, &s, &rr, &ma);
	assert(fabsf(s - 1.00f) < 1e-5f && fabsf(rr - 0.85f) < 1e-5f && fabsf(ma - 0.00f) < 1e-5f);
	isp_udc_stock_preset_params(ISP_UDC_STOCK_PRESET_FAST, &s, &rr, &ma);
	assert(fabsf(s - 1.00f) < 1e-5f && fabsf(rr - 1.00f) < 1e-5f && fabsf(ma - 0.00f) < 1e-5f);

	/* 2. ROI normalization: clipped valid ROI vs degenerate -> {-1,-1,-1,-1} */
	int32_t roi_in[4] = { -20, 10, 500, 120 };
	int32_t roi_out[4] = { 0 };
	bool roi_ok = false;
	isp_udc_stock_normalize_roi(roi_in, true, 160u, 120u, roi_out, &roi_ok);
	assert(roi_ok && roi_out[0] == 0 && roi_out[1] == 10 && roi_out[2] == 160 && roi_out[3] == 120);
	int32_t bad_roi[4] = { 100, 50, 100, 90 };
	isp_udc_stock_normalize_roi(bad_roi, true, 160u, 120u, roi_out, &roi_ok);
	assert(!roi_ok && roi_out[0] == -1 && roi_out[1] == -1 && roi_out[2] == -1 && roi_out[3] == -1);

	/* 3. Direct plane ABI with padded IOSurface stride (64B padding must stay untouched!) */
	const uint32_t W = 64u, H = 48u;
	const size_t YS = W + 64u, UVS = W + 64u;
	uint8_t *y = malloc(H * YS);
	uint8_t *uv = malloc((H / 2u) * UVS);
	assert(y && uv);
	memset(y, 0xA5, H * YS);
	memset(uv, 0x5A, (H / 2u) * UVS);
	for (uint32_t r = 0u; r < H; r++) {
		for (uint32_t c = 0u; c < W; c++) {
			y[r * YS + c] = (c == 0u) ? 5u : ((c == W - 1u) ? 250u : 120u);
		}
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		for (uint32_t c = 0u; c < W; c++) {
			uv[r * UVS + c] = (c == 0u) ? 8u : ((c == W - 1u) ? 248u : 128u);
		}
	}

	struct isp_udc_stock_bridge_ops ops;
	memset(&ops, 0, sizeof(ops));
	ops.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops.nvx_plane_with_roi = mock_nvx_plane_with_roi;
	ops.log_fn = mock_log_sink;
	ops.log_ctx = &g_mock;

	struct isp_udc_stock_bridge_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FULL;
	cfg.has_roi = true;
	cfg.roi[0] = 10; cfg.roi[1] = 8; cfg.roi[2] = 50; cfg.roi[3] = 40;
	cfg.video_range = true;

	struct isp_udc_stock_bridge_result res;
	assert(isp_udc_stock_dehaze_nv12(&ops, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_OK);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_DIRECT_PLANE_ABI) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_ROI) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_VIDEO_RANGE) != 0u);
	assert((res.flags & (ISP_UDC_BRIDGE_F_FALLBACK_C | ISP_UDC_BRIDGE_F_FAIL_CLOSED)) == 0u);
	assert(res.exp_delay_frames == ISP_SENSOR_EXP_DELAY_OV16A1Q);
	assert(!res.diag_logged);
	assert(g_mock.plane_calls == 1u);
	/* Verify 420v clamp enforced & padding bytes 0xA5 / 0x5A strictly untouched! */
	for (uint32_t r = 0u; r < H; r++) {
		assert(y[r * YS + 0u] == 16u);
		assert(y[r * YS + 1u] == 123u);
		assert(y[r * YS + W - 1u] == 235u);
		for (size_t c = W; c < YS; c++) assert(y[r * YS + c] == 0xA5u);
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		assert(uv[r * UVS + 0u] == 16u);
		assert(uv[r * UVS + W - 1u] == 240u);
		for (size_t c = W; c < UVS; c++) assert(uv[r * UVS + c] == 0x5Au);
	}

	/* 4. Direct contiguous ABI (tight contiguous NV12 zero-copy fast path + split repack path) */
	uint8_t *contig = calloc(1u, (size_t)W * H + (size_t)W * (H / 2u));
	assert(contig != NULL);
	memset(contig, 100, (size_t)W * H);
	memset(contig + (size_t)W * H, 128, (size_t)W * (H / 2u));
	struct isp_udc_stock_bridge_ops ops_c;
	memset(&ops_c, 0, sizeof(ops_c));
	ops_c.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops_c.nvx_with_roi = mock_nvx_with_roi;
	ops_c.log_fn = mock_log_sink;
	ops_c.log_ctx = &g_mock;
	cfg.has_roi = false;
	cfg.video_range = false;
	cfg.preset = ISP_UDC_STOCK_PRESET_FAST;
	assert(isp_udc_stock_dehaze_nv12(&ops_c, &cfg, NULL, NULL,
	    contig, W, contig + (size_t)W * H, W, W, H, &res));
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_DIRECT_CONTIG_ABI) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) == 0u);
	assert(contig[0] == 105u && g_mock.contig_calls == 1u);
	assert(g_mock.last_roi[0] == -1 && fabsf(g_mock.last_roi_res - 1.00f) < 1e-5f);
	free(contig);

	/* 5. RPC backend: genuine USED_STOCK_SO passes; silent downgrade (rc=0 without 0x08) MUST FAIL! */
	struct isp_udc_stock_bridge_ops ops_rpc;
	memset(&ops_rpc, 0, sizeof(ops_rpc));
	ops_rpc.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops_rpc.rpc_dehaze_nv12 = mock_rpc_dehaze;
	ops_rpc.backend_ctx = &g_mock;
	ops_rpc.log_fn = mock_log_sink;
	ops_rpc.log_ctx = &g_mock;

	g_mock.rpc_ret = 0;
	g_mock.rpc_flags = ISP_UDC_BRIDGE_F_USED_STOCK_SO;
	assert(isp_udc_stock_dehaze_nv12(&ops_rpc, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert((res.flags & (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND)) ==
	    (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND));

	/* Silent downgrade trap: RPC returns 0 WITHOUT USED_STOCK_SO (0x08) -> rejected fail-closed! */
	uint8_t snap_y0 = y[0];
	g_mock.rpc_ret = 0;
	g_mock.rpc_flags = 0u;
	uint32_t logs_before = g_mock.log_count;
	assert(!isp_udc_stock_dehaze_nv12(&ops_rpc, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_ABI_FLAG);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u);
	assert(res.diag_logged && g_mock.log_count == logs_before + 1u);
	assert(y[0] == snap_y0);

	/* 6. Explicit C fallback mode: NEVER silent (FALLBACK_C=1, USED_STOCK_SO=0, rc<0, diag_logged=1) */
	g_mock.rpc_ret = -11;
	g_mock.rpc_flags = 0u;
	cfg.allow_c_fallback = true;
	logs_before = g_mock.log_count;
	assert(isp_udc_stock_dehaze_nv12(&ops_rpc, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == -11);
	assert((res.flags & ISP_UDC_BRIDGE_F_FALLBACK_C) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u);
	assert(res.diag_logged && g_mock.log_count == logs_before + 1u);
	assert(strstr(g_mock.last_log, "explicit_c_fallback") != NULL);

	/* 7. Default ops registration, ABI version guard, and Jetsam cap guard */
	struct isp_udc_stock_bridge_ops bad_ops = ops;
	bad_ops.abi_version = 99u;
	assert(!isp_udc_stock_bridge_set_default_ops(&bad_ops));
	assert(isp_udc_stock_bridge_set_default_ops(&ops));
	cfg.allow_c_fallback = false;
	assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);

	/* Jetsam cap: 9000x6000 rejected cleanly before any allocation */
	assert(!isp_udc_stock_dehaze_nv12(&ops, &cfg, NULL, NULL, y, 9000u, uv, 9000u, 9000u, 6000u, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_JETSAM_CAP);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);

	struct isp_udc_stock_bridge_stats st;
	isp_udc_stock_bridge_get_stats(&st);
	assert(st.calls_total == 7u && st.stock_so_ok == 4u && st.stock_so_fail == 3u);
	assert(st.c_fallback_count == 1u && st.fail_closed_count == 2u);
	assert(isp_udc_stock_bridge_set_default_ops(NULL));
	free(y);
	free(uv);
	printf("  [2A] Stock libdehaze_nvx.so UDC bridge (RPC/plane/contig/repack/420v/zero-silent-fallback/Jetsam) PASS\n");
}

/* ---- 2B: Stock Sensor Exposure Delay Alignment (N+2 vs N+1) ---- */
static void
test_2b_exposure_delay_parity(void)
{
	assert(isp_sensor_exposure_delay_frames(0u) == 1u); /* OV02F10 Macro */
	assert(isp_sensor_exposure_delay_frames(1u) == 2u); /* OV50E40 Wide / 2x ISZ */
	assert(isp_sensor_exposure_delay_frames(2u) == 2u); /* OV16A1Q Front UDC */
	assert(isp_sensor_exposure_delay_frames(3u) == 2u); /* OV50D40 UW */

	assert(cam_sensor_exposure_delay_frames(0u) == 1u);
	assert(cam_sensor_exposure_delay_frames(1u) == 2u);
	assert(cam_sensor_exposure_delay_frames(2u) == 2u);
	assert(cam_sensor_exposure_delay_frames(3u) == 2u);

	assert(isp_ae_readback_frames_for_sensor(0u) == 4u);
	assert(isp_ae_readback_frames_for_sensor(1u) == 5u);
	assert(isp_ae_readback_frames_for_sensor(2u) == 5u);
	assert(isp_ae_readback_frames_for_sensor(3u) == 5u);

	/* Verify isp_ae() uses per-sensor readback wait & safely guards NULL/NaN */
	struct isp isp;
	isp_init(&isp);
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 2u; /* OV16A1Q UDC (N+2) */
	f.exposure_lines = 2000u;
	f.line_ns = 5000u;
	f.gain = 256u;
	f.gain_unity = 256u;
	f.gain_max = 16320u;
	f.frame_lines_min = 4000u;
	f.frame_lines_max = 65534u;
	f.margin = 16u;
	f.black = 64u;
	struct isp_stats s;
	memset(&s, 0, sizeof(s));
	s.key = 25.0;
	s.bright = 100.0;
	struct redwood_camera_command cmd;
	assert(isp_ae(&isp, &f, &s, &cmd));
	assert(isp.ae_wait == 5u && isp.ae_settle == 1u);
	/* NaN stats & NULL guards */
	s.key = NAN;
	assert(!isp_ae(&isp, &f, &s, &cmd));
	assert(!isp_ae(NULL, &f, &s, &cmd));
	assert(!isp_ae_pending(NULL, &f));
	isp_destroy(&isp);
	printf("  [2B] Stock sensormodule exposure delay alignment (OV50E40/OV50D40/OV16A1Q=N+2, OV02F10=N+1) PASS\n");
}

/* ---- 2C: Multi-Cam AE/AWB/CCM + OTP Handoff & Tuning Safety ---- */
static void
test_2c_multicam_otp_ccm_and_tuning(void)
{
	/* Real NX789J EEPROM-like OTP offsets (unit vs golden) */
	struct cam_sensor_otp_cal otp_wide = { true, 425u, 483u, 446u, 465u };
	struct cam_sensor_otp_cal otp_uw   = { true, 540u, 700u, 524u, 709u };
	struct cam_sensor_otp_cal otp_udc  = { true, 645u, 390u, 661u, 376u };
	struct cam_sensor_otp_cal otp_bad  = { true, 0u, 500u, 500u, 500u };

	/* Exact OTP-aware cross-sensor round-trip across UW <-> Wide <-> UDC */
	float wb_wide[3] = { 2.75f, 1.0f, 1.68f };
	float wb_uw[3] = { 0 }, wb_rt[3] = { 0 };
	assert(cam_convert_wb_cross_sensor_otp(1u, 3u, 5000.0f, wb_wide, &otp_wide, &otp_uw, wb_uw));
	assert(cam_convert_wb_cross_sensor_otp(3u, 1u, 5000.0f, wb_uw, &otp_uw, &otp_wide, wb_rt));
	assert(fabsf(wb_rt[0] - wb_wide[0]) / wb_wide[0] < 0.002f);
	assert(fabsf(wb_rt[1] - 1.0f) < 1e-5f);
	assert(fabsf(wb_rt[2] - wb_wide[2]) / wb_wide[2] < 0.002f);

	/* Wide <-> UDC round-trip with OTP */
	float wb_udc[3] = { 0 }, wb_rt2[3] = { 0 };
	assert(cam_convert_wb_cross_sensor_otp(1u, 2u, 4200.0f, wb_wide, &otp_wide, &otp_udc, wb_udc));
	assert(cam_convert_wb_cross_sensor_otp(2u, 1u, 4200.0f, wb_udc, &otp_udc, &otp_wide, wb_rt2));
	assert(fabsf(wb_rt2[0] - wb_wide[0]) / wb_wide[0] < 0.002f);
	assert(fabsf(wb_rt2[2] - wb_wide[2]) / wb_wide[2] < 0.002f);

	/* Extended warm handoff: UW(s3) -> Wide(s1) sets dst_ccm_invalidated=true, otp_applied=true, N+2 */
	struct cam_warm_handoff_ex_in hi;
	struct cam_warm_handoff_ex_out ho;
	memset(&hi, 0, sizeof(hi));
	hi.base.src_sensor = 3u;
	hi.base.dst_sensor = 1u;
	hi.base.src_exp_ns = 16000000ULL;
	hi.base.src_gain_x = 3.0f;
	hi.base.src_wb[0] = wb_uw[0]; hi.base.src_wb[1] = 1.0f; hi.base.src_wb[2] = wb_uw[2];
	hi.base.src_lux = 240.0f;
	hi.base.src_cct = 5000.0f;
	hi.base.src_drc = 1.40f;
	hi.src_otp = otp_uw;
	hi.dst_otp = otp_wide;
	assert(cam_warm_handoff_transfer_ex(&hi, &ho));
	assert(ho.base.cross_sensor && ho.dst_ccm_invalidated && ho.otp_applied);
	assert(ho.dst_exp_delay_frames == 2u);
	assert(fabsf(ho.base.dst_wb[0] - wb_wide[0]) < 0.02f);
	assert(fabsf(ho.base.dst_wb[2] - wb_wide[2]) < 0.02f);

	/* Same-sensor 1x -> 2x ISZ: dst_ccm_invalidated=false, exact ISZ EV boost, corrupt OTP ignored */
	memset(&hi, 0, sizeof(hi));
	hi.base.src_sensor = 1u;
	hi.base.dst_sensor = 1u;
	hi.src_isz = false;
	hi.dst_isz = true;
	hi.base.src_exp_ns = 10000000ULL;
	hi.base.src_gain_x = 2.0f;
	hi.base.src_wb[0] = wb_wide[0]; hi.base.src_wb[1] = 1.0f; hi.base.src_wb[2] = wb_wide[2];
	hi.base.src_cct = 5000.0f;
	hi.src_otp = otp_bad;
	hi.dst_otp = otp_bad;
	assert(cam_warm_handoff_transfer_ex(&hi, &ho));
	assert(!ho.base.cross_sensor && !ho.dst_ccm_invalidated && !ho.otp_applied);
	assert(fabsf(ho.base.ev_ratio - CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO) < 1e-4f);
	assert(ho.dst_exp_delay_frames == 2u);

	/* Smooth CCM blend: row-sum preservation & NaN rejection */
	float ccm_a[9] = { 2.00f, -0.75f, -0.25f, -0.20f, 1.35f, -0.15f, 0.05f, -0.95f, 1.90f };
	float ccm_b[9] = { 1.70f, -0.50f, -0.20f, -0.10f, 1.20f, -0.10f, 0.02f, -0.62f, 1.60f };
	float ccm_mid[9] = { 0 };
	assert(cam_blend_ccm_smooth(ccm_a, ccm_b, 0.5f, ccm_mid));
	for (int r = 0; r < 3; r++) {
		float rs = ccm_mid[r * 3 + 0] + ccm_mid[r * 3 + 1] + ccm_mid[r * 3 + 2];
		assert(fabsf(rs - 1.0f) < 1e-4f);
	}
	float ccm_nan[9];
	memcpy(ccm_nan, ccm_a, sizeof(ccm_nan));
	ccm_nan[4] = NAN;
	assert(!cam_blend_ccm_smooth(ccm_nan, ccm_b, 0.5f, ccm_mid));

	/* isp_set_ccm(), isp_awb(), isp_tune() corrupt-table & NaN hardening */
	struct isp isp;
	isp_init(&isp);
	isp_set_ccm(&isp, ccm_a);
	assert(fabsf(isp.ccm[0][0] - 2.00f) < 1e-5f);
	isp_set_ccm(&isp, ccm_nan); /* Must NOT overwrite valid CCM with NaN! */
	assert(fabsf(isp.ccm[0][0] - 2.00f) < 1e-5f && isfinite(isp.ccm[1][1]));

	/* isp_tune() with ccm.lights == 0 and degenerate overlapping interval (from <= prev to) */
	struct isp_tuning fake_t;
	memset(&fake_t, 0, sizeof(fake_t));
	isp.tuning = &fake_t;
	isp_tune(&isp, 200.0f, 5000.0f); /* Previously OOB when ccm.lights == 0! */
	assert(!isp.lsc.on && isfinite(isp.ccm[0][0]));
	static const float k_ccm_tbl[9] = { 1.5f, -0.3f, -0.2f, -0.1f, 1.2f, -0.1f, 0.0f, -0.4f, 1.4f };
	fake_t.ccm.lights = 2u;
	fake_t.ccm.light[0].lux_from = 0.0f; fake_t.ccm.light[0].lux_to = 300.0f;
	fake_t.ccm.light[0].ccts = 2u;
	fake_t.ccm.light[0].cct_from[0] = 2800.0f; fake_t.ccm.light[0].cct_to[0] = 5000.0f;
	fake_t.ccm.light[0].cct_from[1] = 4500.0f; fake_t.ccm.light[0].cct_to[1] = 6500.0f; /* overlapping! */
	fake_t.ccm.light[0].v[0] = k_ccm_tbl;
	fake_t.ccm.light[0].v[1] = k_ccm_tbl;
	fake_t.ccm.light[1].lux_from = 250.0f; fake_t.ccm.light[1].lux_to = 500.0f; /* overlapping! */
	fake_t.ccm.light[1].ccts = 1u;
	fake_t.ccm.light[1].cct_from[0] = 2000.0f; fake_t.ccm.light[1].cct_to[0] = 7000.0f;
	fake_t.ccm.light[1].v[0] = k_ccm_tbl;
	isp_tune(&isp, 275.0f, 4750.0f); /* Zero-width / overlapping interval -> 0 div-by-zero, 0 NaN */
	for (int r = 0; r < 3; r++) {
		for (int c = 0; c < 3; c++) assert(isfinite(isp.ccm[r][c]));
	}
	isp_tune(&isp, NAN, NAN);
	isp.tuning = NULL;

	/* isp_awb() with cells == 0 & NaN wb recovery */
	isp.wb[0] = NAN; isp.wb[2] = INFINITY;
	struct isp_stats s0;
	memset(&s0, 0, sizeof(s0));
	isp_awb(&isp, &s0);
	s0.cells = 100u; s0.grey_cells = 50u; s0.grey[0] = 0.5; s0.grey[1] = 0.6;
	isp_awb(&isp, &s0);
	assert(isfinite(isp.wb[0]) && isfinite(isp.wb[2]) && isp.wb[0] >= 0.5f && isp.wb[2] >= 0.5f);
	isp_destroy(&isp);
	printf("  [2C] Multi-cam OTP handoff (UW<->Wide<->ISZ2x<->UDC), CCM blend & isp_tune/AWB hardening PASS\n");
}

/* ---- 2D: Memory/Overflow/Jetsam/NaN Boundaries (M3 + ISP + Portrait) ---- */
static void
test_2d_memory_jetsam_and_nan_boundaries(void)
{
	uint8_t dummy[128];
	memset(dummy, 128, sizeof(dummy));

	/* ZSL oversized dims rejected cleanly */
	struct cam_zsl_ring zring;
	cam_zsl_ring_init(&zring);
	struct cam_zsl_meta zm;
	memset(&zm, 0, sizeof(zm));
	zm.width = 9000u; zm.height = 7000u;
	assert(!cam_zsl_ring_push(&zring, &zm, dummy, 9000u, dummy, 9000u));
	assert(zring.count == 0u);
	cam_zsl_ring_destroy(&zring);

	/* Panorama oversized canvas (>64 MiB) rejected cleanly */
	struct cam_pano_ctx pano;
	cam_pano_init(&pano);
	assert(!cam_pano_start(&pano, 8192u, 8192u, 69.0f, 8192u, 180.0f));
	assert(!cam_pano_start(&pano, 16384u, 200u, 69.0f, 1024u, 90.0f));
	cam_pano_destroy(&pano);

	/* DNG overflow width & NaN CCM rejected/sanitized cleanly */
	struct redwood_camera_frame df;
	memset(&df, 0, sizeof(df));
	df.width = 20000u; df.height = 100u; df.stride = 25000u;
	struct cam_dng_params dp;
	memset(&dp, 0, sizeof(dp));
	dp.frame = &df; dp.raw10 = dummy; dp.raw10_bytes = sizeof(dummy);
	uint8_t *dng_out = NULL; size_t dng_sz = 0u;
	assert(!cam_dng_encode_raw10(&dp, &dng_out, &dng_sz));
	assert(dng_out == NULL);

	/* Zoom controller NaN start_drc / requested_zoom safety */
	struct cam_zoom_ctrl zc;
	cam_zoom_ctrl_init(&zc, 1u);
	zc.trans_total = 4u; zc.trans_step = 1u; zc.start_drc = NAN;
	struct cam_zoom_decision zd;
	float wb_nan[3] = { NAN, 1.0f, INFINITY };
	cam_zoom_ctrl_step_spectral(&zc, NAN, 1000ULL, NAN, NAN, wb_nan, NAN, &zd);
	assert(isfinite(zd.smooth_drc) && isfinite(zd.smooth_ev_scale) &&
	    isfinite(zd.smooth_wb[0]) && isfinite(zd.smooth_wb[2]));

	/* UDC tiled pipelines Jetsam cap guards */
	uint16_t raw16_dummy[64] = { 0 };
	assert(!isp_udc_global_contrast_raw16(raw16_dummy, 20000u, 20000u, 0u, 64u, 1023u, NULL, NULL, 0.5f, 0.0f, NULL));
	assert(!isp_udc_global_contrast_raw10(dummy, 10000u, 10000u, 12500u, 0u, 64u, 1023u, NULL, NULL, 0.5f, 0.0f));

	/* Portrait NaN / oversized / odd-dim / Jetsam boundary guards */
	assert(!camera_portrait_apply_nv12(dummy, 20000u, dummy, 20000u, 20000u, 64u, 0.5f, 0.5f, 0.8f));
	assert(!camera_portrait_apply_nv12(dummy, 64u, dummy, 64u, 63u, 64u, 0.5f, 0.5f, 0.8f));
	assert(!camera_portrait_apply_nv12(dummy, 64u, dummy, 64u, 64u, 64u, NAN, NAN, NAN));
	assert(!camera_portrait_apply_with_mask_nv12(dummy, 64u, dummy, 64u, 64u, 64u,
	    dummy, 5000u, 64u, 0.5f, 0.5f, 0.8f, true));
	assert(!camera_portrait_segment_geodesic_nv12(dummy, 64u, dummy, 64u, 64u, 64u,
	    0.5f, 0.5f, dummy, 2048u, 2048u, NULL, NULL));

	/* Real Portrait execution with NaN focus coords (must clamp safely, 0 UB, 0 leak) */
	const uint32_t PW = 96u, PH = 64u;
	uint8_t *py = calloc(PH, PW + 16u);
	uint8_t *puv = calloc(PH / 2u, PW + 16u);
	uint8_t *pm = calloc(32u, 24u);
	assert(py && puv && pm);
	memset(py, 110, PH * (PW + 16u));
	memset(puv, 128, (PH / 2u) * (PW + 16u));
	for (uint32_t r = 6u; r < 18u; r++) {
		for (uint32_t c = 8u; c < 24u; c++) pm[r * 32u + c] = 255u;
	}
	assert(camera_portrait_apply_with_mask_nv12(py, PW + 16u, puv, PW + 16u, PW, PH,
	    pm, 32u, 24u, NAN, NAN, 0.85f, true));
	free(py); free(puv); free(pm);
	printf("  [2D] Memory/Overflow/Jetsam/NaN boundaries (ZSL/Pano/DNG/Zoom/UDC/Portrait) PASS\n");
}

int
main(void)
{
	test_2a_udc_stock_bridge();
	test_2b_exposure_delay_parity();
	test_2c_multicam_otp_ccm_and_tuning();
	test_2d_memory_jetsam_and_nan_boundaries();
	printf("GATE2_WAVE13_MULTICAM_UDC_ALL_PASS\n");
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

#include "redwood_camera.h"
#include "camera_isp.h"
#include "camera_portrait.h"

static void
tsan_mock_plane(uint8_t *in_y, uint8_t *in_uv, int32_t w, int32_t h, int32_t *roi4,
    uint8_t *out_y, uint8_t *out_uv, float sat_max, float roi_reserve, float manual_add)
{
	(void)roi4; (void)sat_max; (void)roi_reserve; (void)manual_add;
	size_t yn = (size_t)w * (size_t)h;
	size_t uvn = (size_t)w * (size_t)(h / 2);
	for (size_t i = 0; i < yn; i++) {
		out_y[i] = (uint8_t)((in_y[i] < 250u) ? (in_y[i] + 1u) : in_y[i]);
	}
	for (size_t i = 0; i < uvn; i++) {
		out_uv[i] = in_uv[i];
	}
}

static void
tsan_quiet_log(void *ctx, const char *msg)
{
	(void)ctx;
	(void)msg;
}

static void *
tsan_udc_worker(void *arg)
{
	uint32_t tid = *(uint32_t *)arg;
	const uint32_t W = 64u, H = 48u;
	const size_t YS = W + 32u, UVS = W + 32u;
	uint8_t *y = calloc(H, YS);
	uint8_t *uv = calloc(H / 2u, UVS);
	assert(y && uv);

	struct isp_udc_stock_bridge_ops ops;
	memset(&ops, 0, sizeof(ops));
	ops.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops.nvx_plane_with_roi = tsan_mock_plane;
	ops.log_fn = tsan_quiet_log;

	struct isp_udc_stock_bridge_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = (tid & 1u) ? ISP_UDC_STOCK_PRESET_FAST : ISP_UDC_STOCK_PRESET_FULL;
	cfg.has_roi = ((tid & 1u) == 0u);
	cfg.roi[0] = 8; cfg.roi[1] = 8; cfg.roi[2] = 56; cfg.roi[3] = 40;
	cfg.video_range = ((tid & 2u) != 0u);

	for (uint32_t i = 0u; i < 120u; i++) {
		if ((i % 15u) == 0u) {
			assert(isp_udc_stock_bridge_set_default_ops(&ops));
		}
		struct isp_udc_stock_bridge_result res;
		bool ok = isp_udc_stock_dehaze_nv12(
		    ((i & 1u) == 0u) ? &ops : NULL, &cfg, NULL, NULL,
		    y, YS, uv, UVS, W, H, &res);
		assert(ok && (res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		struct isp_udc_stock_bridge_stats st;
		isp_udc_stock_bridge_get_stats(&st);
		assert(st.calls_total >= 1u);
	}
	free(y);
	free(uv);
	return NULL;
}

static void *
tsan_portrait_worker(void *arg)
{
	uint32_t tid = *(uint32_t *)arg;
	const uint32_t W = 96u, H = 64u;
	uint8_t *y = calloc(H, W + 16u);
	uint8_t *uv = calloc(H / 2u, W + 16u);
	uint8_t *m = calloc(32u, 24u);
	assert(y && uv && m);
	memset(y, 120, H * (W + 16u));
	memset(uv, 128, (H / 2u) * (W + 16u));
	for (uint32_t r = 6u; r < 18u; r++) {
		for (uint32_t c = 8u; c < 24u; c++) m[r * 32u + c] = 255u;
	}
	for (uint32_t i = 0u; i < 16u; i++) {
		camera_portrait_set_threads((i + tid) % 4u + 1u);
		assert(camera_portrait_apply_with_mask_nv12(y, W + 16u, uv, W + 16u, W, H,
		    m, 32u, 24u, 0.5f, 0.5f, 0.85f, true));
		struct camera_portrait_stats ps;
		camera_portrait_get_stats(&ps);
		assert(ps.frames_total >= 1u);
	}
	free(y);
	free(uv);
	free(m);
	return NULL;
}

int
main(void)
{
	isp_udc_stock_bridge_reset_stats();
	struct isp_udc_stock_bridge_ops init_ops;
	memset(&init_ops, 0, sizeof(init_ops));
	init_ops.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	init_ops.nvx_plane_with_roi = tsan_mock_plane;
	init_ops.log_fn = tsan_quiet_log;
	assert(isp_udc_stock_bridge_set_default_ops(&init_ops));

	pthread_t th[4];
	uint32_t ids[4] = { 0u, 1u, 2u, 3u };
	for (int i = 0; i < 4; i++) {
		assert(pthread_create(&th[i], NULL, tsan_udc_worker, &ids[i]) == 0);
	}
	for (int i = 0; i < 4; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	struct isp_udc_stock_bridge_stats st;
	isp_udc_stock_bridge_get_stats(&st);
	assert(st.calls_total == 480u && st.stock_so_ok == 480u && st.stock_so_fail == 0u);
	assert(isp_udc_stock_bridge_set_default_ops(NULL));

	camera_portrait_reset_stats();
	for (int i = 0; i < 2; i++) {
		assert(pthread_create(&th[i], NULL, tsan_portrait_worker, &ids[i]) == 0);
	}
	for (int i = 0; i < 2; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	struct camera_portrait_stats ps;
	camera_portrait_get_stats(&ps);
	assert(ps.frames_total == 32u);
	camera_portrait_set_threads(0u);

	printf("GATE3_WAVE13_TSAN_ALL_PASS\n");
	return 0;
}
'''


def make_ioccom_stub(tdir: Path) -> None:
    (tdir / "sys").mkdir(exist_ok=True)
    (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")


def gate2_dual_compiler_asan_ubsan() -> None:
    compilers = find_host_compilers()
    print(f"=== Gate 2: Dual-Compiler ASan+LSan+UBSan ({', '.join(Path(c).name for c in compilers)}) ===")
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="wave13_asan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        src = tdir / "gate2.c"
        src.write_text(GATE2_HARNESS_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            out_bin = tdir / f"gate2_{idx}"
            run([
                cc, "-std=c11", "-O2", "-g",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                f"-I{tdir}",
                f"-I{ROOT / 'userland'}",
                f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
                str(src),
                str(ROOT / "userland/camera_isp.c"),
                str(ROOT / "userland/camera_m3.c"),
                str(ROOT / "userland/camera_portrait.c"),
                "-lpthread", "-lm",
                "-o", str(out_bin),
            ])
            out = run([str(out_bin)], env=env).stdout
            assert "GATE2_WAVE13_MULTICAM_UDC_ALL_PASS" in out
            print(f"  [{tag}]")
            for ln in out.strip().splitlines():
                print(f"    {ln}")
    print(f"  [PASS] Gate 2: {len(compilers)}/{len(compilers)} compilers ASan+LSan+UBSan PASS")


def gate3_dual_compiler_tsan() -> None:
    compilers = find_host_compilers()
    print(f"=== Gate 3: Dual-Compiler ThreadSanitizer ({', '.join(Path(c).name for c in compilers)}) ===")
    env = os.environ.copy()
    env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
    setarch_bin = shutil.which("setarch")
    uname_m = os.uname().machine if hasattr(os, "uname") else ""

    with tempfile.TemporaryDirectory(prefix="wave13_tsan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        src = tdir / "gate3.c"
        src.write_text(GATE3_TSAN_HARNESS_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            out_bin = tdir / f"gate3_{idx}"
            run([
                cc, "-std=c11", "-O2", "-g",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                f"-I{tdir}",
                f"-I{ROOT / 'userland'}",
                f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
                str(src),
                str(ROOT / "userland/camera_isp.c"),
                str(ROOT / "userland/camera_m3.c"),
                str(ROOT / "userland/camera_portrait.c"),
                "-lpthread", "-lm",
                "-o", str(out_bin),
            ])
            # GCC 13 libtsan rejects Linux 6.6+ 32-bit ASLR PIE mappings (0x62xx...);
            # disable ASLR per-process via setarch -R when available (zero host sysctl mutation).
            exec_cmd = [setarch_bin, uname_m, "-R", str(out_bin)] if (setarch_bin and uname_m) else [str(out_bin)]
            out = run(exec_cmd, env=env).stdout
            assert "GATE3_WAVE13_TSAN_ALL_PASS" in out
            print(f"  [{tag}] TSan 0 races (UDC bridge 4T x 120 + Portrait 2T x 16) PASS")
    print(f"  [PASS] Gate 3: {len(compilers)}/{len(compilers)} compilers TSan PASS")


def gate4_ios_arm64e_cross_compile() -> None:
    print("=== Gate 4: Real iOS arm64e Cross-Compile (-Werror, 0 PrivateFrameworks) ===")
    if not ARM64E_CLANG.is_file() or not IOS_SDK.is_dir():
        print("  [SKIP] iOS arm64e SDK/clang-24 not present on this host")
        return

    with tempfile.TemporaryDirectory(prefix="wave13_arm64e_") as td:
        tdir = Path(td)
        targets = [
            ("camera_isp.o", ROOT / "userland/camera_isp.c"),
            ("camera_m3.o", ROOT / "userland/camera_m3.c"),
            ("camera_portrait.o", ROOT / "userland/camera_portrait.c"),
        ]
        objs: list[str] = []
        for obj_name, src_path in targets:
            out_o = tdir / obj_name
            run([
                str(ARM64E_CLANG),
                "--target=arm64e-apple-ios26.0",
                "-isysroot", str(IOS_SDK),
                "-std=c11", "-O2",
                "-Wall", "-Wextra", "-Werror",
                f"-I{ROOT / 'userland'}",
                f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
                "-c", str(src_path),
                "-o", str(out_o),
            ])
            assert out_o.is_file() and out_o.stat().st_size > 4096
            objs.append(str(out_o))

        # Audit no PrivateFrameworks symbols/references in compiled objects
        nm_bin = shutil.which("/opt/unixnu-linux/CommandLineTools/usr/bin/nm") or shutil.which("llvm-nm-18") or shutil.which("nm")
        if nm_bin:
            for obj in objs:
                nm_out = run([nm_bin, obj]).stdout
                assert "PrivateFrameworks" not in nm_out, f"PrivateFrameworks ref in {obj}"
        if OTOOL.is_file():
            for obj in objs:
                ot_out = run([str(OTOOL), "-h", obj]).stdout
                assert "0x0100000c" in ot_out or "ARM64" in ot_out.upper(), f"Non-arm64e Mach-O: {obj}"
        sizes = ", ".join(f"{Path(o).name}={Path(o).stat().st_size}B" for o in objs)
        print(f"  [PASS] Gate 4: arm64e-apple-ios26.0 -Werror 0 warn/0 err ({sizes}, 0 PrivateFrameworks)")


def main() -> int:
    gate1_static_and_stock_elf()
    gate2_dual_compiler_asan_ubsan()
    gate3_dual_compiler_tsan()
    gate4_ios_arm64e_cross_compile()
    print("ALL_WAVE13_CAM_UDC_STOCK_BRIDGE_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
