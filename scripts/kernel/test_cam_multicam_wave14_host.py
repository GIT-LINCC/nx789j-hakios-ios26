#!/usr/bin/env python3
"""Wave 14 Host Verification Suite for NX789J Multi-Cam / UDC RPC / Jetsam / Edge Hardening:
  Gate 1 : Static LF/UTF-8/Stock-First contract & hygiene check.
  Gate 2 : Dual-compiler (clang + gcc) strict -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan:
             - 2A: UDC Stock RPC binder & canonical cam3ad reply mapper (0x08 fail-closed).
             - 2B: ZSL / Live Photo Jetsam 24 MiB slot cap, auto-shrink & cross-sensor trim.
             - 2C: DNG 1.4 2x ISZ (48mm eq), custom DefaultCrop, per-sensor NoiseProfile,
                   non-NUL datetime[20] ASan fix & extreme exposure/gain UBSan clamps.
             - 2D: Panorama extreme gyro / backwards ts / R->L & zero-copy release export.
             - 2E: Zoom backwards clock recovery, P010 corrupt warp guard, ISP TNR 24MP Jetsam cap,
                   Bokeh/Timelapse/Action-EIS/AV-Sync edge hardening.
             - 2F: Portrait YCbCr guided-filter CAM_PORTRAIT_MAX_GUIDE_PIXELS Jetsam cap & boundaries.
  Gate 3 : Dual-compiler (clang + gcc) ThreadSanitizer (TSan) concurrency stress (setarch -R).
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
    print("=== Gate 1: Wave 14 Static LF/UTF-8 & Stock-First Contract Checks ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "scripts/kernel/test_cam_multicam_wave14_host.py",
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
        "isp_udc_stock_bridge_bind_rpc(",
        "isp_udc_stock_bridge_map_cam3ad_reply(",
        "isp_udc_stock_bridge_has_default_ops(",
        "ISP_UDC_BRIDGE_F_USED_STOCK_SO       (1u << 3)",
    ):
        assert tok in isp_h, f"Missing Wave 14 token in camera_isp.h: {tok}"

    m3_h = (ROOT / "userland/camera_m3.h").read_text("utf-8")
    for tok in (
        "CAM_ZSL_MAX_SLOT_BYTES",
        "cam_zsl_ring_trim_for_sensor(",
        "cam_zsl_ring_resident_bytes(",
        "cam_dng_encode_raw10_ex(",
        "cam_pano_export_nv12_and_release(",
    ):
        assert tok in m3_h, f"Missing Wave 14 token in camera_m3.h: {tok}"

    port_h = (ROOT / "userland/camera_portrait.h").read_text("utf-8")
    assert "CAM_PORTRAIT_MAX_GUIDE_PIXELS" in port_h
    port_c = (ROOT / "userland/camera_portrait.c").read_text("utf-8")
    assert port_c.count("defined(__aarch64__)") == 1, "camera_portrait.c must route NEON via CAM_PORTRAIT_NEON"
    print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0) & Wave 14 contracts present")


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

struct w14_rpc_ctx {
	int32_t  reply_status;
	uint32_t reply_used_stock;
	bool     reply_repacked;
	uint32_t calls;
	uint32_t logs;
};

static void
w14_log_sink(void *ctx, const char *msg)
{
	struct w14_rpc_ctx *st = (struct w14_rpc_ctx *)ctx;
	(void)msg;
	if (st != NULL) st->logs++;
}

static int32_t
w14_cam3ad_rpc_adapter(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	struct w14_rpc_ctx *st = (struct w14_rpc_ctx *)ctx;
	(void)uv; (void)uv_stride; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add; (void)roi4;
	st->calls++;
	int32_t rc = isp_udc_stock_bridge_map_cam3ad_reply(
	    st->reply_status, st->reply_used_stock, st->reply_repacked, out_backend_flags);
	if (rc == ISP_UDC_STOCK_OK) {
		for (uint32_t r = 0u; r < height; r++) {
			uint8_t *yr = y + (size_t)r * y_stride;
			for (uint32_t c = 0u; c < width; c++) {
				yr[c] = (yr[c] <= 250u) ? (uint8_t)(yr[c] + 4u) : 254u;
			}
		}
	}
	return rc;
}

/* ---- 2A: UDC Stock RPC Binder & Canonical cam3ad Reply Mapper ---- */
static void
test_2a_udc_rpc_mapper_and_binder(void)
{
	uint32_t fl = 0xDEADBEEFu;
	assert(isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, false, &fl) == ISP_UDC_STOCK_OK);
	assert(fl == (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND));

	assert(isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, true, &fl) == ISP_UDC_STOCK_OK);
	assert(fl == (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND | ISP_UDC_BRIDGE_F_REPACKED));

	/* Silent downgrade: status==0 but used_stock_so==0 MUST fail closed with -7 and flags==0 */
	fl = 0xFFFFFFFFu;
	assert(isp_udc_stock_bridge_map_cam3ad_reply(0, 0u, true, &fl) == ISP_UDC_STOCK_ERR_ABI_FLAG);
	assert(fl == 0u);
	assert(isp_udc_stock_bridge_map_cam3ad_reply(0, 2u, false, &fl) == ISP_UDC_STOCK_ERR_ABI_FLAG);
	assert(fl == 0u);

	/* Error status mapping */
	assert(isp_udc_stock_bridge_map_cam3ad_reply(-13, 1u, false, &fl) == -13 && fl == 0u);
	assert(isp_udc_stock_bridge_map_cam3ad_reply(7, 1u, false, &fl) == ISP_UDC_STOCK_ERR_RUNTIME && fl == 0u);

	/* End-to-end bind / execute / unbind */
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	assert(!isp_udc_stock_bridge_has_default_ops());

	struct w14_rpc_ctx rctx;
	memset(&rctx, 0, sizeof(rctx));
	rctx.reply_status = 0;
	rctx.reply_used_stock = 1u;
	rctx.reply_repacked = true;
	assert(isp_udc_stock_bridge_bind_rpc(w14_cam3ad_rpc_adapter, &rctx, w14_log_sink, &rctx));
	assert(isp_udc_stock_bridge_has_default_ops());

	const uint32_t W = 32u, H = 24u;
	uint8_t *y = calloc(1u, W * H);
	uint8_t *uv = calloc(1u, W * (H / 2u));
	assert(y && uv);
	memset(y, 100, W * H);
	memset(uv, 128, W * (H / 2u));

	struct isp_udc_stock_bridge_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FULL;
	struct isp_udc_stock_bridge_result res;
	assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, W, uv, W, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_OK);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_RPC_BACKEND) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) != 0u);
	assert(y[0] == 104u && rctx.calls == 1u);

	/* Silent downgrade through adapter -> fail-closed */
	rctx.reply_used_stock = 0u;
	assert(!isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, W, uv, W, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_ABI_FLAG);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u);
	assert(y[0] == 104u && rctx.logs == 1u);

	/* Unbind -> fails closed with NO_BACKEND */
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	assert(!isp_udc_stock_bridge_has_default_ops());
	assert(!isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, W, uv, W, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_NO_BACKEND);
	free(y);
	free(uv);
	printf("  [2A] UDC Stock RPC mapper & default binder PASS\n");
}

/* ---- 2B: ZSL Jetsam Slot Cap, Auto-Shrink & Cross-Sensor Trim ---- */
static void
test_2b_zsl_jetsam_and_trim(void)
{
	struct cam_zsl_ring ring;
	cam_zsl_ring_init(&ring);

	/* 1. Oversized 36 MiB frame (6000x4000 NV12) rejected before any allocation */
	uint8_t dummy[16] = { 0 };
	struct cam_zsl_meta m;
	memset(&m, 0, sizeof(m));
	m.sensor = 1u;
	m.width = 6000u;
	m.height = 4000u;
	assert(!cam_zsl_ring_push(&ring, &m, dummy, 6000u, dummy, 6000u));
	assert(cam_zsl_ring_resident_bytes(&ring) == 0u);

	/* 2. Push 12MP (4096x3072 = 18 MiB) into slot 0, then push 1080p (1920x1080 = 3 MiB)
	 *    around the ring to verify slot 0 auto-shrinks instead of permanently pinning 18 MiB! */
	const uint32_t W12 = 4096u, H12 = 3072u;
	uint8_t *y12 = calloc(1u, (size_t)W12 * H12);
	uint8_t *uv12 = calloc(1u, (size_t)W12 * (H12 / 2u));
	assert(y12 && uv12);
	m.width = W12;
	m.height = H12;
	m.sequence = 1u;
	m.pts_ns = 100000000ULL;
	m.af_sharpness = 500.0f;
	m.af_settled = true;
	m.ae_settled = true;
	assert(cam_zsl_ring_push(&ring, &m, y12, W12, uv12, W12));
	size_t rss_after_12mp = cam_zsl_ring_resident_bytes(&ring);
	assert(rss_after_12mp == (size_t)W12 * H12 + (size_t)W12 * (H12 / 2u));
	free(y12);
	free(uv12);

	const uint32_t W2 = 1920u, H2 = 1080u;
	uint8_t *y2 = calloc(1u, (size_t)W2 * H2);
	uint8_t *uv2 = calloc(1u, (size_t)W2 * (H2 / 2u));
	assert(y2 && uv2);
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		m.width = W2;
		m.height = H2;
		m.sequence = 2u + i;
		m.pts_ns = 200000000ULL + (uint64_t)i * 33333333ULL;
		assert(cam_zsl_ring_push(&ring, &m, y2, W2, uv2, W2));
	}
	size_t expected_8x1080p = (size_t)CAM_ZSL_RING_CAP * ((size_t)W2 * H2 + (size_t)W2 * (H2 / 2u));
	assert(cam_zsl_ring_resident_bytes(&ring) == expected_8x1080p);

	/* 3. Rapid lens switch Wide (1, N+2) -> Macro (0, OV02F10 N+1) trims all stale Wide slots & RSS */
	assert(cam_sensor_exposure_delay_frames(0u) == 1u);
	assert(cam_sensor_exposure_delay_frames(2u) == 2u);
	uint32_t trimmed = cam_zsl_ring_trim_for_sensor(&ring, 0u, true);
	assert(trimmed == CAM_ZSL_RING_CAP);
	assert(ring.count == 0u);
	assert(cam_zsl_ring_resident_bytes(&ring) == 0u);
	assert(cam_zsl_ring_pick_best(&ring, 500000000ULL, CAM_ZSL_DEFAULT_MAX_AGE_NS, NULL) == -1);

	/* Push 2 fresh Macro (sensor 0) frames + 1 UDC (sensor 2) frame, trim for UDC -> only UDC survives */
	m.sensor = 0u; m.width = 640u; m.height = 480u; m.sequence = 20u;
	assert(cam_zsl_ring_push(&ring, &m, y2, 640u, uv2, 640u));
	m.sequence = 21u;
	assert(cam_zsl_ring_push(&ring, &m, y2, 640u, uv2, 640u));
	m.sensor = 2u; m.sequence = 22u;
	assert(cam_zsl_ring_push(&ring, &m, y2, 640u, uv2, 640u));
	assert(cam_zsl_ring_trim_for_sensor(&ring, 2u, true) == 2u);
	assert(ring.count == 1u);
	int best = cam_zsl_ring_pick_best(&ring, m.pts_ns, CAM_ZSL_DEFAULT_MAX_AGE_NS, NULL);
	assert(best >= 0 && ring.slots[best].meta.sensor == 2u);

	free(y2);
	free(uv2);
	cam_zsl_ring_destroy(&ring);
	printf("  [2B] ZSL 24MiB slot cap, auto-shrink & cross-sensor trim PASS\n");
}

/* ---- 2C: DNG 1.4 2x ISZ / Crop / Non-NUL datetime / Extreme Exposure-Gain ---- */
static void
test_2c_dng_isz2x_and_edge_safety(void)
{
	const uint32_t W = 64u, H = 48u;
	const uint32_t stride = (W * 5u) / 4u;
	uint8_t *raw10 = calloc(1u, (size_t)stride * H);
	assert(raw10 != NULL);
	memset(raw10, 0x40, (size_t)stride * H);

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u; /* OV50E40 */
	f.width = W;
	f.height = H;
	f.stride = stride;
	f.bayer = 0u;
	f.black = 64u;
	f.exposure_lines = 1000u;
	f.line_ns = 5333u;
	f.gain = 256u;
	f.gain_unity = 128u;

	struct cam_dng_params p;
	memset(&p, 0, sizeof(p));
	p.frame = &f;
	p.raw10 = raw10;
	p.raw10_bytes = (size_t)stride * H;
	p.wb[0] = 2.0f; p.wb[1] = 1.0f; p.wb[2] = 1.6f;
	p.exif_orientation = 6;
	/* Non-NUL-terminated 20-byte datetime buffer -> ASan would catch raw strlen() OOB! */
	memset(p.datetime, '9', sizeof(p.datetime));

	/* 1. Wide 1x baseline */
	uint8_t *dng_w = NULL;
	size_t sz_w = 0u;
	struct cam_dng_verify_info info_w;
	assert(cam_dng_encode_raw10(&p, &dng_w, &sz_w));
	assert(cam_dng_validate_buffer(dng_w, sz_w, &info_w));
	assert(info_w.focal_35mm == 24u);
	assert(strcmp(info_w.unique_model, "NX789J OV50E40 Wide") == 0);
	assert(info_w.default_crop_origin[0] == 0u && info_w.default_crop_size[0] == W);
	free(dng_w);

	/* 2. OV50E40 2x ISZ + custom even-aligned DefaultCrop */
	struct cam_dng_ext_meta ext;
	memset(&ext, 0, sizeof(ext));
	ext.isz_2x = true;
	ext.has_crop = true;
	ext.crop_x = 8u; ext.crop_y = 4u; ext.crop_w = 48u; ext.crop_h = 40u;
	uint8_t *dng_isz = NULL;
	size_t sz_isz = 0u;
	struct cam_dng_verify_info info_isz;
	assert(cam_dng_encode_raw10_ex(&p, &ext, &dng_isz, &sz_isz));
	assert(cam_dng_validate_buffer(dng_isz, sz_isz, &info_isz));
	assert(info_isz.focal_35mm == 48u);
	assert(fabs(info_isz.focal_mm - 5.43) < 0.01 && fabs(info_isz.fnumber - 1.88) < 0.01);
	assert(strcmp(info_isz.unique_model, "NX789J OV50E40 2x ISZ") == 0);
	assert(info_isz.default_crop_origin[0] == 8u && info_isz.default_crop_origin[1] == 4u);
	assert(info_isz.default_crop_size[0] == 48u && info_isz.default_crop_size[1] == 40u);
	assert(info_isz.noise_profile[2] > info_w.noise_profile[2]);
	free(dng_isz);

	/* Invalid odd/OOB custom crop rejected fail-closed */
	ext.crop_x = 3u;
	assert(!cam_dng_encode_raw10_ex(&p, &ext, &dng_isz, &sz_isz));
	ext.crop_x = 24u; ext.crop_w = 48u; /* 24 + 48 > 64 */
	assert(!cam_dng_encode_raw10_ex(&p, &ext, &dng_isz, &sz_isz));

	/* 3. Extreme exposure_lines & gain UBSan clamp check */
	f.exposure_lines = UINT32_MAX;
	f.line_ns = 100000u;
	f.gain = UINT32_MAX;
	f.gain_unity = 1u;
	uint8_t *dng_ext = NULL;
	size_t sz_ext = 0u;
	struct cam_dng_verify_info info_ext;
	assert(cam_dng_encode_raw10(&p, &dng_ext, &sz_ext));
	assert(cam_dng_validate_buffer(dng_ext, sz_ext, &info_ext));
	assert(info_ext.exposure_sec <= 60.001 && info_ext.exposure_sec >= 59.999);
	assert(info_ext.iso == 65535u);
	free(dng_ext);

	/* 4. Per-sensor NoiseProfile ordering (UDC > UW > Wide 1x) */
	f.exposure_lines = 1000u; f.line_ns = 5333u; f.gain = 128u; f.gain_unity = 128u;
	f.sensor = 3u;
	uint8_t *dng_uw = NULL, *dng_udc = NULL;
	size_t sz_uw = 0u, sz_udc = 0u;
	struct cam_dng_verify_info info_uw, info_udc;
	assert(cam_dng_encode_raw10(&p, &dng_uw, &sz_uw) && cam_dng_validate_buffer(dng_uw, sz_uw, &info_uw));
	f.sensor = 2u;
	assert(cam_dng_encode_raw10(&p, &dng_udc, &sz_udc) && cam_dng_validate_buffer(dng_udc, sz_udc, &info_udc));
	assert(info_udc.noise_profile[2] > info_uw.noise_profile[2]);
	assert(info_uw.noise_profile[2] > info_w.noise_profile[2] * 0.5); /* gain 1x vs 2x above */
	free(dng_uw);
	free(dng_udc);
	free(raw10);
	printf("  [2C] DNG 1.4 2x ISZ / Crop / non-NUL datetime / extreme exposure-gain PASS\n");
}

/* ---- 2D: Panorama Extreme Gyro, Backwards TS, R->L & Zero-Copy Release Export ---- */
static void
test_2d_pano_hardening_and_zero_copy_export(void)
{
	const uint32_t FW = 160u, FH = 120u;
	uint8_t *fy = malloc((size_t)FW * FH);
	uint8_t *fuv = malloc((size_t)FW * (FH / 2u));
	assert(fy && fuv);
	for (uint32_t r = 0u; r < FH; r++) {
		for (uint32_t c = 0u; c < FW; c++) {
			fy[r * FW + c] = (uint8_t)((r * 3u + c * 5u) & 0xFFu);
		}
	}
	for (uint32_t r = 0u; r < FH / 2u; r++) {
		for (uint32_t c = 0u; c < FW; c++) {
			fuv[r * FW + c] = (uint8_t)(64u + ((r + c) & 0x7Fu));
		}
	}

	/* 1. Extreme gyro + backwards timestamp stress (no UBSan overflow, bounded pitch) */
	struct cam_pano_ctx ctx;
	cam_pano_init(&ctx);
	assert(cam_pano_start(&ctx, FW, FH, 70.0f, 512u, 240.0f));
	struct cam_gyro_sample g = { 0 };
	struct cam_pano_step_out st;
	uint64_t ts = 1000000000ULL;
	assert(cam_pano_feed_frame(&ctx, ts, &g, fy, FW, fuv, FW, &st));

	/* Backwards timestamp must not integrate bogus dt */
	g.wy_rad_s = 1e6f;
	g.wx_rad_s = -1e6f;
	assert(cam_pano_feed_frame(&ctx, ts - 50000000ULL, &g, fy, FW, fuv, FW, &st));
	assert((st.guide_flags & CAM_PANO_GUIDE_TOO_FAST) != 0u);
	assert(fabsf(ctx.pitch_rad) <= 1.5001f);

	/* Forward extreme gyro steps still stay strictly bounded */
	for (int k = 1; k <= 8; k++) {
		ts += 33333333ULL;
		if (!cam_pano_feed_frame(&ctx, ts, &g, fy, FW, fuv, FW, &st)) break;
		assert(fabsf(ctx.pitch_rad) <= 1.5001f);
		assert(ctx.used_w <= ctx.max_canvas_w);
	}
	cam_pano_destroy(&ctx);

	/* 2. Bit-exact parity between cam_pano_export_nv12() and cam_pano_export_nv12_and_release()
	 *    for BOTH L->R (+1) and R->L (-1) pan directions! */
	for (int dir = -1; dir <= 1; dir += 2) {
		cam_pano_init(&ctx);
		assert(cam_pano_start(&ctx, FW, FH, 70.0f, 512u, 240.0f));
		ts = 2000000000ULL;
		g.wx_rad_s = 0.02f;
		g.wy_rad_s = 0.45f * (float)dir;
		for (int k = 0; k < 14; k++) {
			ts += 33333333ULL;
			if (!cam_pano_feed_frame(&ctx, ts, &g, fy, FW, fuv, FW, &st)) break;
		}
		assert(cam_pano_finish(&ctx));
		assert(ctx.direction == dir);

		uint8_t *copy_y = NULL, *copy_uv = NULL;
		uint32_t cw = 0u, ch = 0u;
		assert(cam_pano_export_nv12(&ctx, &copy_y, &copy_uv, &cw, &ch));

		uint8_t *rel_y = NULL, *rel_uv = NULL;
		uint32_t rw = 0u, rh = 0u;
		assert(cam_pano_export_nv12_and_release(&ctx, &rel_y, &rel_uv, &rw, &rh));
		assert(ctx.canvas_y == NULL && ctx.canvas_uv == NULL && ctx.state == CAM_PANO_IDLE);
		assert(cw == rw && ch == rh && cw >= 64u);
		assert(memcmp(copy_y, rel_y, (size_t)cw * ch) == 0);
		assert(memcmp(copy_uv, rel_uv, (size_t)cw * (ch / 2u)) == 0);
		free(copy_y); free(copy_uv);
		free(rel_y);  free(rel_uv);
		cam_pano_destroy(&ctx);
	}
	free(fy);
	free(fuv);
	printf("  [2D] Panorama extreme gyro, backwards ts, R->L & zero-copy export PASS\n");
}

/* ---- 2E: Zoom Backwards Clock, P010 Corrupt Warp, ISP TNR/Bokeh/Timelapse/EIS/AVSync ---- */
static void
test_2e_zoom_p010_and_isp_edges(void)
{
	/* 1. Zoom controller backwards monotonic clock recovery */
	struct cam_zoom_ctrl zc;
	cam_zoom_ctrl_init(&zc, 3u);
	float wb[3] = { 1.8f, 1.0f, 1.5f };
	struct cam_zoom_decision dec;
	cam_zoom_ctrl_step(&zc, 1.2f, 10000ULL, 250.0f, wb, 1.0f, &dec);
	assert(dec.active_sensor == 1u && dec.sensor_switched);

	/* Clock jumps backwards to 500 ms: re-anchors cleanly, dwell protects at 500, switches at 700! */
	cam_zoom_ctrl_step(&zc, 0.5f, 500ULL, 250.0f, wb, 1.0f, &dec);
	assert(dec.active_sensor == 1u && !dec.sensor_switched);
	cam_zoom_ctrl_step(&zc, 0.5f, 700ULL, 250.0f, wb, 1.0f, &dec);
	assert(dec.active_sensor == 3u && dec.sensor_switched);

	/* 2. P010 warp bounds guards */
	struct cam_p010_eis_warp warp;
	assert(!cam_p010_eis_compute_warp(20000u, 2000u, 1920u, 1080u, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, &warp));
	uint16_t pbuf[64] = { 0 };
	memset(&warp, 0, sizeof(warp));
	warp.kind = CAM_P010_WARP_IDENTITY;
	warp.src_w = 8u; warp.src_h = 8u; warp.dst_w = 8u; warp.dst_h = 8u;
	warp.int_x0 = 4u; /* 4 + 8 > 8 -> OOB! */
	assert(!cam_p010_eis_apply_slice(&warp, pbuf, 16u, pbuf, 16u, pbuf, 16u, pbuf, 16u, 0u, 8u));
	warp.kind = CAM_P010_WARP_BOX2X;
	warp.int_x0 = 0u; /* dst_w*2 = 16 > src_w = 8 -> OOB! */
	assert(!cam_p010_eis_apply_slice(&warp, pbuf, 16u, pbuf, 16u, pbuf, 16u, pbuf, 16u, 0u, 8u));
	warp.kind = CAM_P010_WARP_SHIFT1X;
	warp.x0_px = NAN; warp.step_x_px = 1.0f; warp.step_y_px = 1.0f;
	assert(!cam_p010_eis_apply_slice(&warp, pbuf, 16u, pbuf, 16u, pbuf, 16u, pbuf, 16u, 0u, 8u));

	/* 3. ISP TNR >24MP Jetsam cap + undersized stride guards */
	struct isp_tnr tnr;
	memset(&tnr, 0, sizeof(tnr));
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u; f.width = 4096u; f.height = 3072u; f.exposure_lines = 100u; f.gain = 128u; f.gain_unity = 128u;
	assert(!isp_tnr_prepare(&tnr, NULL, &f, 16384u, 16384u));
	assert(!isp_tnr_prepare(&tnr, NULL, &f, 8192u, 4096u)); /* 32MP > 24MP cap */
	assert(isp_tnr_prepare(&tnr, NULL, &f, 64u, 48u));
	uint8_t tiny[32] = { 0 };
	isp_tnr_estimate_motion(&tnr, NULL, &f, tiny, 16u); /* stride < 64 safely ignored */
	isp_tnr_apply_slice(&tnr, NULL, &f, tiny, 16u, tiny, 16u, 0u, 48u);
	isp_denoise_preview_slice(&tnr, NULL, &f, tiny, 16u, tiny, 16u, 0u, 48u, false);
	isp_tnr_destroy(&tnr);

	/* 4. isp_enhance_still_nv12 & isp_apply_portrait_bokeh_nv12 invalid dim/NaN guards */
	isp_enhance_still_nv12(NULL, NULL, tiny, 16u, tiny, 16u, 33u, 32u, false);
	isp_enhance_still_nv12(NULL, NULL, tiny, 16u, tiny, 16u, 32u, 32u, false);
	isp_apply_portrait_bokeh_nv12(tiny, 64u, tiny, 64u, 64u, 64u, 0.5f, 0.5f, NAN);
	isp_apply_portrait_bokeh_nv12(tiny, 64u, tiny, 64u, 33u, 32u, 0.5f, 0.5f, 0.8f);
	isp_apply_portrait_bokeh_nv12(tiny, 20000u, tiny, 20000u, 20000u, 20000u, 0.5f, 0.5f, 0.8f);

	/* 5. isp_timelapse_step zero-fps / zero-target / overflow guards */
	struct isp_timelapse tl;
	memset(&tl, 0, sizeof(tl));
	tl.active = true;
	tl.out_fps = 0u;
	tl.target_max_frames = 0u;
	tl.interval = 0u;
	uint64_t pts = 0u;
	assert(isp_timelapse_step(&tl, 1000000ULL, &pts, NULL));
	tl.emitted_frames = UINT64_MAX / 10ULL;
	assert(isp_timelapse_step(&tl, 2000000ULL, &pts, NULL));
	assert(pts >= 1000000ULL);

	/* 6. isp_action_eis_update NaN / huge gyro & isp_av_sync_step NaN pll_period / huge jump */
	struct isp_action_eis ae;
	isp_action_eis_reset(&ae, 69.4f, 0.01637f);
	isp_action_eis_push_gyro(&ae, 10000000ULL, 1e30f, -1e30f, 1e30f);
	float dx = 9.0f, dy = 9.0f, rx = 9.0f, ry = 9.0f;
	assert(!isp_action_eis_update(&ae, &f, NULL, 20000000ULL, NAN, 40.0f, 40.0f, &dx, &dy, &rx, &ry));
	assert(isp_action_eis_update(&ae, &f, NULL, 20000000ULL, 1.2f, 40.0f, 40.0f, &dx, &dy, &rx, &ry));
	assert(isfinite(dx) && isfinite(dy) && isfinite(rx) && isfinite(ry));
	assert(fabsf(dx) <= 40.01f && fabsf(dy) <= 40.01f);

	struct isp_av_sync av;
	isp_av_sync_reset(&av, 33333333ULL, 2000000LL);
	assert(isp_av_sync_step(&av, 1000000000ULL, 1ULL, 33333333ULL) == 1000000000ULL);
	av.pll_period_ns = NAN;
	uint64_t p2 = isp_av_sync_step(&av, 1033333333ULL, 2ULL, 33333333ULL);
	assert(p2 > 1000000000ULL && isfinite(av.pll_period_ns));
	uint64_t p3 = isp_av_sync_step(&av, (uint64_t)INT64_MAX + 5000000000ULL, 3ULL, 33333333ULL);
	assert(p3 > p2);
	printf("  [2E] Zoom clock, P010 warp, ISP TNR/Bokeh/Timelapse/EIS/AVSync PASS\n");
}

/* ---- 2F: Portrait YCbCr Guided-Filter Jetsam Pixel Cap & Focal Edge Guards ---- */
static void
test_2f_portrait_jetsam_and_edges(void)
{
	/* 1. 2048x2048 exceeds CAM_PORTRAIT_MAX_GUIDE_PIXELS (1024*1024): MUST return immediately
	 *    with zero allocation and zero write to sentinel output! */
	uint8_t dummy_in[16] = { 128 };
	float sent_a[4] = { -1.25f, -1.25f, -1.25f, -1.25f };
	float sent_u[4] = { -2.25f, -2.25f, -2.25f, -2.25f };
	float sent_v[4] = { -3.25f, -3.25f, -3.25f, -3.25f };
	float sent_b[4] = { -4.25f, -4.25f, -4.25f, -4.25f };
	camera_portrait_refine_guided_matte_ycbcr(
	    dummy_in, dummy_in, dummy_in, 2048u, 2048u,
	    dummy_in, 16u, 16u, sent_a, sent_u, sent_v, sent_b, 4u, 0.0015f);
	camera_portrait_refine_guided_matte(
	    dummy_in, 2048u, 2048u, dummy_in, 16u, 16u, sent_a, sent_b, 4u, 0.0025f);
	assert(sent_a[0] == -1.25f && sent_u[0] == -2.25f && sent_v[0] == -3.25f && sent_b[0] == -4.25f);

	/* 2. Geodesic segmentation at extreme corners (0,0), (1,1) and NaN focal coordinates */
	const uint32_t W = 96u, H = 72u;
	uint8_t *y = calloc(1u, W * H);
	uint8_t *uv = calloc(1u, W * (H / 2u));
	uint8_t *mask = calloc(1u, 48u * 36u);
	assert(y && uv && mask);
	memset(y, 35, W * H);
	memset(uv, 128, W * (H / 2u));
	for (uint32_t r = 18u; r < 54u; r++) {
		for (uint32_t c = 28u; c < 68u; c++) {
			y[r * W + c] = 210u;
		}
	}
	float fg = 0.0f, sep = 0.0f;
	(void)camera_portrait_segment_geodesic_nv12(y, W, uv, W, W, H, 0.0f, 0.0f, mask, 48u, 36u, &fg, &sep);
	(void)camera_portrait_segment_geodesic_nv12(y, W, uv, W, W, H, 1.0f, 1.0f, mask, 48u, 36u, &fg, &sep);
	assert(camera_portrait_segment_geodesic_nv12(y, W, uv, W, W, H, NAN, NAN, mask, 48u, 36u, &fg, &sep));
	assert(fg > 0.10f && fg < 0.60f && sep > 50.0f);

	/* 3. Valid guided YCbCr refinement within pixel cap */
	float *ay = calloc(48u * 36u, sizeof(float));
	float *au = calloc(48u * 36u, sizeof(float));
	float *av = calloc(48u * 36u, sizeof(float));
	float *gb = calloc(48u * 36u, sizeof(float));
	assert(ay && au && av && gb);
	camera_portrait_refine_guided_matte_ycbcr(y, y, y, 48u, 36u, mask, 48u, 36u, ay, au, av, gb, 3u, 0.0015f);
	for (size_t i = 0; i < 48u * 36u; i++) {
		assert(isfinite(ay[i]) && isfinite(au[i]) && isfinite(av[i]) && isfinite(gb[i]));
	}
	free(ay); free(au); free(av); free(gb);
	free(y); free(uv); free(mask);
	printf("  [2F] Portrait YCbCr Jetsam pixel cap & focal edge guards PASS\n");
}

int
main(void)
{
	test_2a_udc_rpc_mapper_and_binder();
	test_2b_zsl_jetsam_and_trim();
	test_2c_dng_isz2x_and_edge_safety();
	test_2d_pano_hardening_and_zero_copy_export();
	test_2e_zoom_p010_and_isp_edges();
	test_2f_portrait_jetsam_and_edges();
	printf("ALL WAVE 14 GATE 2 TESTS PASSED\n");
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

static int32_t
tsan_rpc_fn(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	(void)ctx; (void)uv; (void)uv_stride; (void)width; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add; (void)roi4;
	int32_t rc = isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, false, out_backend_flags);
	if (rc == 0) {
		for (uint32_t r = 0u; r < height; r++) {
			y[r * y_stride] ^= 1u;
		}
	}
	return rc;
}

static void *
tsan_worker(void *arg)
{
	int id = *(int *)arg;
	const uint32_t W = 64u, H = 48u;
	uint8_t *y = calloc(1u, W * H);
	uint8_t *uv = calloc(1u, W * (H / 2u));
	uint8_t *mask = calloc(1u, 32u * 24u);
	assert(y && uv && mask);
	memset(y, 120, W * H);
	memset(uv, 128, W * (H / 2u));
	memset(mask, 200, 32u * 24u);

	struct isp_udc_stock_bridge_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = (id & 1) ? ISP_UDC_STOCK_PRESET_FAST : ISP_UDC_STOCK_PRESET_FULL;

	for (int it = 0; it < 20; it++) {
		if ((it % 5) == 0 && id == 0) {
			assert(isp_udc_stock_bridge_bind_rpc(tsan_rpc_fn, NULL, NULL, NULL));
		}
		(void)isp_udc_stock_bridge_has_default_ops();
		struct isp_udc_stock_bridge_result res;
		assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, W, uv, W, W, H, &res));
		assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		struct isp_udc_stock_bridge_stats st;
		isp_udc_stock_bridge_get_stats(&st);
		assert(st.stock_so_ok >= 1u);
		if ((it % 4) == 0) {
			assert(camera_portrait_apply_with_mask_nv12(y, W, uv, W, W, H,
			    mask, 32u, 24u, 0.5f, 0.5f, 0.7f, true));
		}
	}
	free(y); free(uv); free(mask);
	return NULL;
}

int
main(void)
{
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(tsan_rpc_fn, NULL, NULL, NULL));
	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan_worker, &ids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	printf("ALL WAVE 14 GATE 3 TSAN STRESS TESTS PASSED\n");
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
    with tempfile.TemporaryDirectory(prefix="w14_asan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "harness_w14.c"
        harness.write_text(GATE2_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w14_asan_{Path(cc).name}"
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
            assert "ALL WAVE 14 GATE 2 TESTS PASSED" in out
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
    with tempfile.TemporaryDirectory(prefix="w14_tsan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "tsan_w14.c"
        harness.write_text(GATE3_TSAN_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w14_tsan_{Path(cc).name}"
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
            assert "ALL WAVE 14 GATE 3 TSAN STRESS TESTS PASSED" in out
            print(f"  [PASS] Gate 3 ({Path(cc).name}): TSan 0 data races")


def gate4_arm64e_ios_cross_compile() -> None:
    print("=== Gate 4: Real iOS arm64e Cross-Compile & 0 PrivateFrameworks Audit ===")
    if not ARM64E_CLANG.is_file() or not IOS_SDK.is_dir():
        print("  [SKIP] Gate 4: arm64e clang-24 or iPhoneOS.sdk not present on this host")
        return
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    with tempfile.TemporaryDirectory(prefix="w14_arm64e_") as td:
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
    print("=== WAVE 14 HOST VERIFICATION SUITE: ALL GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
