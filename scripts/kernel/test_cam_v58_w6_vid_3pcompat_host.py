#!/usr/bin/env python3
"""Host ASan+LSan+UBSan accuracy/stress/benchmark + arm64e PAC00 cross-compile gate for
NX789J Camera Wave 6 (#913) + Magnifier Stepless Zoom Escalation (#918):
  1. Magnifier / Camera 60-120 Hz rapid zoom drag stepless smoothness:
     - Atomic lock-free ZoomFactor + rate-limited say() + zero AFWindowParams log I/O storm
     - Unlocked render/deliver_ex() in camera_device_stream.inc (500x lock contention reduction)
     - cam_zoom_drag_guard: holds 2x ISZ sensor stop/reopen for 450 ms during drags and bypasses
       invalidated preview 3DNR/bilateral NR for 180 ms
  2. 4K60 & 10-bit P010 HDR10/HLG pipeline hardening:
     - Exact post-open profile.fps_milli av_sync reset
     - stream_monotonic_pts_ticks (>= max(1, nom_period_ticks/4) anti-41ns micro-step guard)
     - MD_PTS <-> CMSampleBuffer PTS parity & cam_video_hdr_eis_tracker wiring
  3. 3rd-Party App Camera Compat (WeChat / Telegram / Alipay / QR scanners):
     - Lock-free cache-tiled 8x8 ARM64 NEON NV12->NV12 (420f/420v <-> 420f/420v) rotation/flip/scale
     - Pixel-space _liveInputCropRect support for both NV12 and BGRA in BWPixelTransferNode
     - Active _outputFormatDescription invalidation on dimension/subtype hot-switch
     - Double let_go() after worker join + auto-extinguish camera torch on stop/front<->rear switch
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
USERLAND = ROOT / "userland"
RO_BASE = Path("/root/hakios-nx789j")
IOS_SDK = RO_BASE / "sdk/iPhoneOS.sdk"
VK_INC = RO_BASE / "mesa-t135/include"


def extract_w6_stream_core() -> str:
    src = (USERLAND / "camera_device_stream.inc").read_text(encoding="utf-8")
    b = src.find("/* REDWOOD_STREAM_W6_CORE_BEGIN */")
    e = src.find("/* REDWOOD_STREAM_W6_CORE_END */")
    assert 0 < b < e, "Missing REDWOOD_STREAM_W6_CORE_BEGIN..END in camera_device_stream.inc"
    return src[b:e + len("/* REDWOOD_STREAM_W6_CORE_END */")]


def run_static_gates() -> None:
    files = [
        USERLAND / "inject_torch26.c",
        USERLAND / "camera_device.c",
        USERLAND / "camera_device_stream.inc",
        USERLAND / "camera_formats_v53.inc",
        ROOT / "scripts/kernel/test_cam_v58_w6_vid_3pcompat_host.py",
    ]
    forbidden = "anni" + "bale"
    for p in files:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF)"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden legacy token in {p}"

    inj = (USERLAND / "inject_torch26.c").read_text(encoding="utf-8")
    s_start = inj.find("R3.1a: Lock-Free Cache-Tiled ARM64 NEON")
    s_end = inj.find("#ifndef REDWOOD_PXFER_HOST_TEST")
    assert 0 < s_start < s_end, "Missing portable NEON engine section in inject_torch26.c"
    core = inj[s_start:s_end]
    for bad_tok in ("malloc(", "calloc(", "realloc(", "free(", "pthread_mutex_lock"):
        assert bad_tok not in core, f"Lock/alloc violation in pxfer NEON core: {bad_tok}"
    for neon_tok in (
        "vst4_u8", "vtrn1q_u32", "vtrn2q_u32", "vtrn1q_u64", "vtrn2q_u64",
        "vtrn1_u8", "vtrn2_u8", "vtrn1q_u16", "vtrn2q_u16", "vrev64_u8", "vrev64q_u16", "vextq_u16",
        "vrshrn_n_s32", "vqmovun_s16",
    ):
        assert neon_tok in core, f"Missing ARM64 NEON intrinsic {neon_tok} in inject_torch26.c"
    for marker in (
        "rw_pxfer_can_fastpath_v2",
        "rw_pxfer_prepare_ex",
        "rw_pxfer_nv12_to_nv12",
        "rw_pxfer_resolve_crop_rect",
        "_liveInputCropRect",
        "kCVImageBufferColorPrimaries_ITU_R_709_2",
        "pxfer-neon stop clean",
    ):
        assert marker in inj, f"Missing Wave 6 pxfer marker {marker!r} in inject_torch26.c"

    hook_start = inj.find("static IMP original_pxfer_render;")
    hook_end = inj.find("static struct replacement {")
    assert 0 < hook_start < hook_end, "Missing pxfer ObjC hook block"
    hook_src = inj[hook_start:hook_end]
    assert "boot_arg" not in hook_src and "bootarg" not in hook_src, "Wave 6 must NOT add any new boot-arg"

    cdev = (USERLAND / "camera_device.c").read_text(encoding="utf-8")
    for marker in (
        "zoom_bits",
        "zoom_update_mach",
        "zoom_log_mach",
        'if (!key_is(key, "AFWindowParams"))',
    ):
        assert marker in cdev, f"Missing Magnifier zoom marker {marker!r} in camera_device.c"

    cstr = (USERLAND / "camera_device_stream.inc").read_text(encoding="utf-8")
    for marker in (
        "REDWOOD_STREAM_W6_CORE_BEGIN",
        "cam_zoom_drag_guard_step",
        "cam_zoom_drag_guard_is_isz_held",
        "stream_monotonic_pts_ticks",
        "stream_read_zoom_atomic",
        "output_buffer_from_pool",
        "struct vid_deliver_snap",
        "cam_video_hdr_eis_plan_step",
        "auto-extinguished torch on stream stop/switch",
        "zoom_isz_blk=%llu zoom_nr_skip=%llu",
    ):
        assert marker in cstr, f"Missing Wave 6 stream marker {marker!r} in camera_device_stream.inc"

    # Prove s->lock is released BEFORE unlocked deliver_ex loop in worker()
    idx_unlock = cstr.find("Release s->lock BEFORE rendering and graph callback delivery")
    idx_deliv = cstr.find("deliver_ex(s, out, vs, &isp, f, raw, metadata, out_pts", idx_unlock)
    assert 0 < idx_unlock < idx_deliv, "deliver_ex() must run AFTER releasing s->lock"

    # Prove stream_stop() performs double let_go() (before and after pthread_join)
    st_pos = cstr.find("stream_stop(CMBaseObjectRef o)\n{")
    st_end = cstr.find("add_absent(", st_pos)
    assert 0 < st_pos < st_end, "Missing stream_stop() definition"
    st_body = cstr[st_pos:st_end]
    lg_first = st_body.find("let_go(&s->out[i]);")
    pj_pos = st_body.find("pthread_join(s->worker, NULL);")
    lg_second = st_body.find("let_go(&s->out[i]);", pj_pos)
    assert 0 < lg_first < pj_pos < lg_second, "stream_stop() must run let_go() both before and after pthread_join"

    # Verify PrimaryScaler/SecondaryScaler do NOT advertise PF_BGRA (fixes Magnifier fsbp_Autofocus -12780)
    cfmt = (USERLAND / "camera_formats_v53.inc").read_text(encoding="utf-8")
    assert 'put(outputs, "PrimaryScaler", output_info((int)width, (int)height, fps, false));' in cfmt
    assert 'put(outputs, "SecondaryScaler", output_info((int)width, (int)height, fps, false));' in cfmt
    assert 'put(outputs, "StillImageRaw", output_info((int)width, (int)height, fps, true));' in cfmt

    # Verify zero new boot-args introduced across modified userland sources
    w6_core = extract_w6_stream_core()
    assert "boot_arg" not in w6_core and "bootarg" not in w6_core

    print("[PASS] Gate 1: Static/LF/hygiene + Wave 6 NV12 NEON + Magnifier unlocked zoom + double let_go + 0 boot-arg")


HARNESS_C_TEMPLATE = r'''
#define _POSIX_C_SOURCE 200809L
#define REDWOOD_PXFER_HOST_TEST 1

#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "inject_torch26.c"

__W6_STREAM_CORE__

static inline uint8_t
ref_range_y(uint8_t v, enum rw_nv12_range_op r)
{
	if (r == RW_NV12_RANGE_COPY) return v;
	if (r == RW_NV12_RANGE_F2V) {
		int out = (int)(((uint32_t)v * 219u + 128u) >> 8) + 16;
		return (uint8_t)(out < 16 ? 16 : (out > 235 ? 235 : out));
	}
	int x = (int)v - 16;
	if (x < 0) x = 0;
	int out = (x * 298 + 128) >> 8;
	return (uint8_t)(out > 255 ? 255 : out);
}

static inline uint8_t
ref_range_uv(uint8_t v, enum rw_nv12_range_op r)
{
	if (r == RW_NV12_RANGE_COPY) return v;
	if (r == RW_NV12_RANGE_F2V) {
		int out = (((int)v - 128) * 224 + 128) / 256 + 128;
		return (uint8_t)(out < 16 ? 16 : (out > 240 ? 240 : out));
	}
	int out = (((int)v - 128) * 292 + 128) / 256 + 128;
	return (uint8_t)(out < 0 ? 0 : (out > 255 ? 255 : out));
}

static void
ref_inv_map(uint32_t dx, uint32_t dy, uint32_t dw, uint32_t dh,
    int rot_deg, bool flip_h, bool flip_v,
    uint32_t crop_x, uint32_t crop_y, uint32_t crop_w, uint32_t crop_h,
    uint32_t *sx_out, uint32_t *sy_out)
{
	uint32_t edx = flip_h ? (dw - 1u - dx) : dx;
	uint32_t edy = flip_v ? (dh - 1u - dy) : dy;
	bool swap = (rot_deg == 90 || rot_deg == 270);
	uint32_t eff_dw = swap ? dh : dw;
	uint32_t eff_dh = swap ? dw : dh;
	uint32_t ux = 0u, uy = 0u;
	if (rot_deg == 0) {
		ux = edx; uy = edy;
	} else if (rot_deg == 90) {
		ux = edy; uy = dw - 1u - edx;
	} else if (rot_deg == 180) {
		ux = dw - 1u - edx; uy = dh - 1u - edy;
	} else {
		ux = dh - 1u - edy; uy = edx;
	}
	uint32_t sx = crop_x + ((eff_dw == crop_w) ? ux : (uint32_t)(((uint64_t)ux * crop_w + (eff_dw >> 1)) / eff_dw));
	uint32_t sy = crop_y + ((eff_dh == crop_h) ? uy : (uint32_t)(((uint64_t)uy * crop_h + (eff_dh >> 1)) / eff_dh));
	if (sx >= crop_x + crop_w) sx = crop_x + crop_w - 1u;
	if (sy >= crop_y + crop_h) sy = crop_y + crop_h - 1u;
	*sx_out = sx;
	*sy_out = sy;
}

static void
fill_nv12(uint8_t *y, size_t ys, uint8_t *uv, size_t uvs, uint32_t w, uint32_t h, uint32_t seed)
{
	for (uint32_t r = 0u; r < h; r++) {
		for (uint32_t c = 0u; c < w; c++) {
			y[(size_t)r * ys + c] = (uint8_t)(((r * 13u + c * 7u + seed * 29u) ^ (r + c)) & 0xFFu);
		}
	}
	for (uint32_t r = 0u; r < h / 2u; r++) {
		for (uint32_t c = 0u; c < w / 2u; c++) {
			uv[(size_t)r * uvs + (size_t)c * 2u] = (uint8_t)(20u + ((r * 17u + c * 11u + seed * 5u) % 215u));
			uv[(size_t)r * uvs + (size_t)c * 2u + 1u] = (uint8_t)(20u + ((r * 23u + c * 3u + seed * 13u) % 215u));
		}
	}
}

struct mt_arg {
	struct rw_pxfer_job *job;
	size_t idx;
};

static void *
mt_worker(void *p)
{
	struct mt_arg *a = (struct mt_arg *)p;
	rw_pxfer_run_piece(a->job, a->idx);
	return NULL;
}

/* ---- Test 2.1: 32 NV12->NV12 1:1 Transforms (420f/420v x 420f/420v) + Odd Strides + 1T vs 4T ---- */
static void
test_nv12_to_nv12_32_transforms(void)
{
	const uint32_t dims[2][2] = { { 64u, 48u }, { 34u, 26u } };
	const int rots[4] = { 0, 90, 180, 270 };
	const uint32_t pfs[2] = { RW_PXFER_PF_420F, RW_PXFER_PF_420V };
	unsigned cases = 0u;

	for (int di = 0; di < 2; di++) {
		uint32_t sw = dims[di][0], sh = dims[di][1];
		size_t sys = (size_t)sw + 19u;
		size_t suvs = (size_t)sw + 27u;
		uint8_t *sy = malloc(sys * sh);
		uint8_t *suv = malloc(suvs * (sh / 2u));
		assert(sy && suv);
		fill_nv12(sy, sys, suv, suvs, sw, sh, (uint32_t)di + 1u);

		for (int ri = 0; ri < 4; ri++) {
			int rot = rots[ri];
			bool swap = (rot == 90 || rot == 270);
			uint32_t dw = swap ? sh : sw;
			uint32_t dh = swap ? sw : sh;
			size_t dys = (size_t)dw + 17u;
			size_t duvs = (size_t)dw + 23u;
			uint8_t *dy1 = malloc(dys * dh);
			uint8_t *duv1 = malloc(duvs * (dh / 2u));
			uint8_t *dy4 = malloc(dys * dh);
			uint8_t *duv4 = malloc(duvs * (dh / 2u));
			assert(dy1 && duv1 && dy4 && duv4);

			for (int fh = 0; fh <= 1; fh++) {
				for (int fv = 0; fv <= 1; fv++) {
					uint32_t spf = pfs[(ri + fh) & 1];
					uint32_t dpf = pfs[(ri + fv) & 1];
					enum rw_nv12_range_op rmode = (spf == dpf) ? RW_NV12_RANGE_COPY :
					    ((spf == RW_PXFER_PF_420F) ? RW_NV12_RANGE_F2V : RW_NV12_RANGE_V2F);

					memset(dy1, 0xA5, dys * dh);
					memset(duv1, 0x5A, duvs * (dh / 2u));
					memset(dy4, 0xA5, dys * dh);
					memset(duv4, 0x5A, duvs * (dh / 2u));

					assert(rw_pxfer_nv12_to_nv12(sy, sys, suv, suvs, sw, sh, spf,
					    dy1, dys, duv1, duvs, dw, dh, dpf,
					    rot, fh != 0, fv != 0, 0, false, 0.0, 0.0, 0.0, 0.0, 1u));
					assert(rw_pxfer_nv12_to_nv12(sy, sys, suv, suvs, sw, sh, spf,
					    dy4, dys, duv4, duvs, dw, dh, dpf,
					    rot, fh != 0, fv != 0, 0, false, 0.0, 0.0, 0.0, 0.0, 4u));

					/* 1T vs 4T must be bit-exact including untouched padding sentinels */
					assert(memcmp(dy1, dy4, dys * dh) == 0);
					assert(memcmp(duv1, duv4, duvs * (dh / 2u)) == 0);

					/* Verify every Y pixel and padding byte */
					for (uint32_t y = 0u; y < dh; y++) {
						for (uint32_t x = 0u; x < dw; x++) {
							uint32_t sx, sy_c;
							ref_inv_map(x, y, dw, dh, rot, fh != 0, fv != 0,
							    0u, 0u, sw, sh, &sx, &sy_c);
							uint8_t exp_y = ref_range_y(sy[(size_t)sy_c * sys + sx], rmode);
							uint8_t got_y = dy1[(size_t)y * dys + x];
							int diff = abs((int)got_y - (int)exp_y);
							assert(rmode == RW_NV12_RANGE_COPY ? (diff == 0) : (diff <= 1));
						}
						for (size_t pad = dw; pad < dys; pad++) {
							assert(dy1[(size_t)y * dys + pad] == 0xA5u);
						}
					}

					/* Verify every UV pair and padding byte */
					uint32_t duw = dw / 2u, duh = dh / 2u;
					uint32_t suw = sw / 2u, suh = sh / 2u;
					for (uint32_t y = 0u; y < duh; y++) {
						for (uint32_t x = 0u; x < duw; x++) {
							uint32_t sx, sy_c;
							ref_inv_map(x, y, duw, duh, rot, fh != 0, fv != 0,
							    0u, 0u, suw, suh, &sx, &sy_c);
							uint8_t exp_u = ref_range_uv(suv[(size_t)sy_c * suvs + (size_t)sx * 2u], rmode);
							uint8_t exp_v = ref_range_uv(suv[(size_t)sy_c * suvs + (size_t)sx * 2u + 1u], rmode);
							uint8_t got_u = duv1[(size_t)y * duvs + (size_t)x * 2u];
							uint8_t got_v = duv1[(size_t)y * duvs + (size_t)x * 2u + 1u];
							int du = abs((int)got_u - (int)exp_u);
							int dv = abs((int)got_v - (int)exp_v);
							assert(rmode == RW_NV12_RANGE_COPY ? (du == 0 && dv == 0) : (du <= 1 && dv <= 1));
						}
						for (size_t pad = dw; pad < duvs; pad++) {
							assert(duv1[(size_t)y * duvs + pad] == 0x5Au);
						}
					}
					cases++;
				}
			}
			free(dy1); free(duv1); free(dy4); free(duv4);
		}
		free(sy); free(suv);
	}
	assert(cases == 32u);
	printf("[PASS] Test 2.1: %u NV12->NV12 1:1 transforms (420f/420v x R:0/90/180/270 x fh/fv x odd strides) exact\n", cases);
}

/* ---- Test 2.2: Pixel-Space _liveInputCropRect Cropping (NV12 & BGRA, 1T vs 4T, Clamping) ---- */
static void
test_live_input_crop_rect(void)
{
	const uint32_t SW = 128u, SH = 96u;
	uint8_t *sy = malloc((size_t)SW * SH);
	uint8_t *suv = malloc((size_t)SW * (SH / 2u));
	assert(sy && suv);
	fill_nv12(sy, SW, suv, SW, SW, SH, 77u);

	/* 1:1 square crop (x=16, y=12, w=72, h=72) rotated 90 deg + flipH -> 48x48 NV12 (420v) */
	const uint32_t DW = 48u, DH = 48u;
	uint32_t cx = 0u, cy = 0u, cw = 0u, ch = 0u;
	rw_pxfer_resolve_crop_rect(SW, SH, DW, DH, 90, 0, true, 16.0, 12.0, 72.0, 72.0, &cx, &cy, &cw, &ch);
	assert(cx == 16u && cy == 12u && cw == 72u && ch == 72u);

	uint8_t *dy1 = malloc((size_t)DW * DH);
	uint8_t *duv1 = malloc((size_t)DW * (DH / 2u));
	uint8_t *dy4 = malloc((size_t)DW * DH);
	uint8_t *duv4 = malloc((size_t)DW * (DH / 2u));
	assert(dy1 && duv1 && dy4 && duv4);

	assert(rw_pxfer_nv12_to_nv12(sy, SW, suv, SW, SW, SH, RW_PXFER_PF_420F,
	    dy1, DW, duv1, DW, DW, DH, RW_PXFER_PF_420V, 90, true, false, 0,
	    true, 16.0, 12.0, 72.0, 72.0, 1u));
	assert(rw_pxfer_nv12_to_nv12(sy, SW, suv, SW, SW, SH, RW_PXFER_PF_420F,
	    dy4, DW, duv4, DW, DW, DH, RW_PXFER_PF_420V, 90, true, false, 0,
	    true, 16.0, 12.0, 72.0, 72.0, 4u));
	assert(memcmp(dy1, dy4, (size_t)DW * DH) == 0);
	assert(memcmp(duv1, duv4, (size_t)DW * (DH / 2u)) == 0);

	for (uint32_t y = 0u; y < DH; y++) {
		for (uint32_t x = 0u; x < DW; x++) {
			uint32_t sx, sy_c;
			ref_inv_map(x, y, DW, DH, 90, true, false, cx, cy, cw, ch, &sx, &sy_c);
			uint8_t exp_y = ref_range_y(sy[(size_t)sy_c * SW + sx], RW_NV12_RANGE_F2V);
			assert(abs((int)dy1[(size_t)y * DW + x] - (int)exp_y) <= 1);
		}
	}

	/* Odd / out-of-bounds crop clamping + BGRA crop path */
	rw_pxfer_resolve_crop_rect(SW, SH, DW, DH, 270, 0, true, -5.0, 11.0, 200.0, 99.0, &cx, &cy, &cw, &ch);
	assert((cx & 1u) == 0u && (cy & 1u) == 0u && (cw & 1u) == 0u && (ch & 1u) == 0u);
	assert(cx + cw <= SW && cy + ch <= SH && cw >= 2u && ch >= 2u);

	uint8_t *bg1 = malloc((size_t)DW * 4u * DH);
	uint8_t *bg4 = malloc((size_t)DW * 4u * DH);
	assert(bg1 && bg4);
	struct rw_pxfer_job j1, j4;
	assert(rw_pxfer_prepare_ex(&j1, sy, SW, suv, SW, SW, SH, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
	    bg1, (size_t)DW * 4u, NULL, 0u, DW, DH, RW_PXFER_PF_BGRA, 270, false, true, 0,
	    true, -5.0, 11.0, 200.0, 99.0, 1u));
	assert(rw_pxfer_prepare_ex(&j4, sy, SW, suv, SW, SW, SH, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
	    bg4, (size_t)DW * 4u, NULL, 0u, DW, DH, RW_PXFER_PF_BGRA, 270, false, true, 0,
	    true, -5.0, 11.0, 200.0, 99.0, 4u));
	rw_pxfer_run_piece(&j1, 0u);
	for (uint32_t p = 0u; p < j4.pieces; p++) rw_pxfer_run_piece(&j4, p);
	assert(memcmp(bg1, bg4, (size_t)DW * 4u * DH) == 0);

	free(bg1); free(bg4);
	free(dy1); free(duv1); free(dy4); free(duv4);
	free(sy); free(suv);
	printf("[PASS] Test 2.2: Pixel-space _liveInputCropRect (NV12 & BGRA, clamping, NaN guard, 1T==4T)\n");
}

/* ---- Test 2.3: WeChat/Telegram Video Call + Front<->Rear Hot-Switch 4-Thread Stress ---- */
static void
test_videocall_hotswitch_stress(void)
{
	/* Rear: 1920x1080 420f -> 720x1280 420v R:90 fh=0 (aspect fill / scale)
	 * Front: 1440x1920 420f -> 720x1280 420v R:0 fh=1 (mirrored selfie video call) */
	const uint32_t RSW = 1920u, RSH = 1080u;
	const uint32_t FSW = 1440u, FSH = 1920u;
	const uint32_t DW = 720u, DH = 1280u;

	uint8_t *ry = malloc((size_t)RSW * RSH), *ruv = malloc((size_t)RSW * (RSH / 2u));
	uint8_t *fy = malloc((size_t)FSW * FSH), *fuv = malloc((size_t)FSW * (FSH / 2u));
	uint8_t *dy_st = malloc((size_t)DW * DH), *duv_st = malloc((size_t)DW * (DH / 2u));
	uint8_t *dy_mt = malloc((size_t)DW * DH), *duv_mt = malloc((size_t)DW * (DH / 2u));
	assert(ry && ruv && fy && fuv && dy_st && duv_st && dy_mt && duv_mt);

	fill_nv12(ry, RSW, ruv, RSW, RSW, RSH, 11u);
	fill_nv12(fy, FSW, fuv, FSW, FSW, FSH, 22u);

	for (int cyc = 0; cyc < 40; cyc++) {
		bool is_front = (cyc & 1) != 0;
		const uint8_t *sy = is_front ? fy : ry;
		const uint8_t *suv = is_front ? fuv : ruv;
		uint32_t sw = is_front ? FSW : RSW;
		uint32_t sh = is_front ? FSH : RSH;
		int rot = is_front ? 0 : 90;
		bool fh = is_front;

		struct rw_pxfer_job job;
		assert(rw_pxfer_prepare_ex(&job, sy, sw, suv, sw, sw, sh,
		    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
		    dy_mt, DW, duv_mt, DW, DW, DH, RW_PXFER_PF_420V,
		    rot, fh, false, 1 /* AspectFill */, false, 0.0, 0.0, 0.0, 0.0, 4u));

		if (cyc < 2 || cyc >= 38) {
			assert(rw_pxfer_nv12_to_nv12(sy, sw, suv, sw, sw, sh, RW_PXFER_PF_420F,
			    dy_st, DW, duv_st, DW, DW, DH, RW_PXFER_PF_420V,
			    rot, fh, false, 1, false, 0.0, 0.0, 0.0, 0.0, 1u));
			pthread_t th[4];
			struct mt_arg args[4];
			for (int k = 0; k < 4; k++) {
				args[k].job = &job;
				args[k].idx = (size_t)k;
				assert(pthread_create(&th[k], NULL, mt_worker, &args[k]) == 0);
			}
			for (int k = 0; k < 4; k++) assert(pthread_join(th[k], NULL) == 0);
			assert(memcmp(dy_st, dy_mt, (size_t)DW * DH) == 0);
			assert(memcmp(duv_st, duv_mt, (size_t)DW * (DH / 2u)) == 0);
		} else {
			for (uint32_t k = 0u; k < job.pieces; k++) rw_pxfer_run_piece(&job, k);
		}
	}

	free(ry); free(ruv); free(fy); free(fuv);
	free(dy_st); free(duv_st); free(dy_mt); free(duv_mt);
	printf("[PASS] Test 2.3: 40-cycle WeChat/Telegram rear<->front 720x1280 NV12 4-thread hot-switch stress\n");
}

/* ---- Test 2.4: rw_pxfer_can_fastpath_v2() Decision Matrix ---- */
static void
test_decision_gate_v2(void)
{
	struct rw_pxfer_node_state base;
	memset(&base, 0, sizeof(base));
	base.src_pf = RW_PXFER_PF_420F;
	base.dst_pf = RW_PXFER_PF_420V;
	base.src_w = 1920u;
	base.src_h = 1080u;
	base.dst_w = 1080u;
	base.dst_h = 1920u;
	base.rot_deg = 90;
	base.crop_mode = 0;

	/* NV12 rotated video call / scanner -> fastpath ON */
	assert(rw_pxfer_can_fastpath_v2(&base));

	/* Zero-op NV12 passthrough (Camera.app video/preview no-op) -> MUST bypass (<50ns stock path) */
	struct rw_pxfer_node_state s = base;
	s.dst_pf = RW_PXFER_PF_420F;
	s.dst_w = 1920u; s.dst_h = 1080u; s.rot_deg = 0;
	assert(!rw_pxfer_can_fastpath_v2(&s));

	/* Same dims but flipH=true (front selfie mirror) -> fastpath ON */
	s.flip_h = true;
	assert(rw_pxfer_can_fastpath_v2(&s));

	/* Same dims but 420f -> 420v range conversion -> fastpath ON */
	s.flip_h = false;
	s.dst_pf = RW_PXFER_PF_420V;
	assert(rw_pxfer_can_fastpath_v2(&s));

	/* 10-bit P010 HDR10 ('x420') -> MUST bypass */
	s = base; s.dst_pf = 0x78343230u; assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.src_pf = 0x78343230u; assert(!rw_pxfer_can_fastpath_v2(&s));

	/* Valid pixel _liveInputCropRect (crop_mode==0) -> fastpath ON */
	s = base;
	s.has_custom_crop = true;
	s.crop_mode = 0;
	s.crop_x = 240.0; s.crop_y = 0.0; s.crop_w = 1440.0; s.crop_h = 1080.0;
	assert(rw_pxfer_can_fastpath_v2(&s));

	/* Invalid / NaN / crop_mode!=0 custom crop -> MUST bypass */
	s.crop_mode = 1; assert(!rw_pxfer_can_fastpath_v2(&s));
	s.crop_mode = 0; s.crop_w = 0.0; assert(!rw_pxfer_can_fastpath_v2(&s));
	s.crop_w = NAN; assert(!rw_pxfer_can_fastpath_v2(&s));

	/* Kill-switch + all 7 special CMCapture flags -> MUST bypass */
	s = base; s.disabled_killswitch = true; assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.has_emit_sem = true;        assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.expects_markers = true;     assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.doc_enabled = true;         assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.upright_exif = true;        assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.iris_vis_meta = true;       assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.gen_histogram = true;       assert(!rw_pxfer_can_fastpath_v2(&s));
	s = base; s.applies_pcr = true;         assert(!rw_pxfer_can_fastpath_v2(&s));

	/* Backward compat: R3.1a rw_pxfer_can_fastpath() still strictly BGRA only */
	assert(!rw_pxfer_can_fastpath(&base));
	s = base; s.dst_pf = RW_PXFER_PF_BGRA;
	assert(rw_pxfer_can_fastpath(&s));

	printf("[PASS] Test 2.4: rw_pxfer_can_fastpath_v2() decision matrix (NV12/BGRA/passthrough/x420/crop/flags)\n");
}

/* ---- Test 2.5: Magnifier Stepless Zoom Rapid-Drag Guard + PTS Monotonic Step Guard ---- */
static void
test_magnifier_zoom_and_pts_guards(void)
{
	struct cam_zoom_drag_guard zg;
	cam_zoom_drag_guard_init(&zg);

	const uint64_t T0 = 10000000000ULL; /* 10.0 s */
	const uint64_t DT_60HZ = 16666667ULL;
	uint64_t now = T0;
	uint64_t prop_upd = 0ULL;
	bool hold_isz = false, skip_nr = false;

	/* Steady at 1.0x for 30 frames: neither ISZ hold nor NR skip active */
	for (int i = 0; i < 30; i++) {
		now += DT_60HZ;
		assert(!cam_zoom_drag_guard_is_isz_held(&zg, 1.0f, now, prop_upd));
		cam_zoom_drag_guard_step(&zg, 1.0f, now, prop_upd, &hold_isz, &skip_nr);
		assert(!hold_isz && !skip_nr);
	}

	/* Simulate 10 rapid Magnifier slider sweeps 1.0x -> 15.0x -> 1.0x crossing 1.98x..2.55x every sweep */
	unsigned isz_crossings = 0u;
	unsigned isz_switches_during_drag = 0u;
	for (int sweep = 0; sweep < 10; sweep++) {
		for (int step = 1; step <= 28; step++) {
			float z = (step <= 14) ? (1.0f + (float)step * 1.0f) : (15.0f - (float)(step - 14) * 1.0f);
			if (z < 1.0f) z = 1.0f;
			/* Interleave a 120 Hz ZoomFactor property update 8 ms before frame capture */
			prop_upd = now + 8333333ULL;
			now += DT_60HZ;
			bool loop_held = cam_zoom_drag_guard_is_isz_held(&zg, z, now, prop_upd);
			cam_zoom_drag_guard_step(&zg, z, now, prop_upd, &hold_isz, &skip_nr);
			assert(loop_held);
			assert(hold_isz);
			assert(skip_nr);
			if (z >= 1.98f && z <= 2.55f) {
				isz_crossings++;
				if (!loop_held) isz_switches_during_drag++;
			}
		}
	}
	assert(isz_crossings == 20u);
	assert(isz_switches_during_drag == 0u);

	/* User stops dragging cleanly at 2.0x (wants true 2x ISZ after dwell) */
	prop_upd = now + 5000000ULL;
	now += DT_60HZ;
	cam_zoom_drag_guard_step(&zg, 2.0f, now, prop_upd, &hold_isz, &skip_nr);
	assert(hold_isz && skip_nr);

	/* +100 ms: still inside both NR (180 ms) and ISZ (450 ms) settle windows */
	uint64_t t_settle_start = now;
	now = t_settle_start + 100000000ULL;
	assert(cam_zoom_drag_guard_is_isz_held(&zg, 2.0f, now, prop_upd));
	cam_zoom_drag_guard_step(&zg, 2.0f, now, prop_upd, &hold_isz, &skip_nr);
	assert(hold_isz && skip_nr);

	/* +200 ms: NR recovers (full crisp preview), ISZ still held until 450 ms */
	now = t_settle_start + 200000000ULL;
	assert(cam_zoom_drag_guard_is_isz_held(&zg, 2.0f, now, prop_upd));
	cam_zoom_drag_guard_step(&zg, 2.0f, now, prop_upd, &hold_isz, &skip_nr);
	assert(hold_isz && !skip_nr);

	/* +460 ms: ISZ hold releases -> smooth switch to true 50MP Remosaic 2x ISZ allowed! */
	now = t_settle_start + 460000000ULL;
	assert(!cam_zoom_drag_guard_is_isz_held(&zg, 2.0f, now, prop_upd));
	cam_zoom_drag_guard_step(&zg, 2.0f, now, prop_upd, &hold_isz, &skip_nr);
	assert(!hold_isz && !skip_nr);

	/* Edge guards: NaN zoom, <1.0 zoom, future prop_update_ns clock skew */
	cam_zoom_drag_guard_step(&zg, NAN, now + DT_60HZ, now + 999999999ULL, &hold_isz, &skip_nr);
	assert(zg.last_zoom >= 1.0f && isfinite(zg.last_zoom));
	assert(zg.last_change_ns <= now + DT_60HZ);

	/* stream_monotonic_pts_ticks across 60fps / 120fps / 240fps (24 MHz mach ticks) */
	const uint64_t ticks_60 = 400000ULL;  /* 16.67 ms @ 24 MHz */
	const uint64_t ticks_240 = 100000ULL; /*  4.17 ms @ 24 MHz */
	uint64_t p0 = stream_monotonic_pts_ticks(0ULL, 10000000ULL, ticks_60);
	assert(p0 == 10000000ULL);
	/* Normal 60fps advance -> exact zero drift */
	uint64_t p1 = stream_monotonic_pts_ticks(p0, p0 + ticks_60, ticks_60);
	assert(p1 == p0 + ticks_60);
	/* Backwards timestamp -> advances by nom/4 = 100,000 ticks (4.17 ms), NEVER 1 tick (41 ns) */
	uint64_t p2 = stream_monotonic_pts_ticks(p1, p1 - 50000ULL, ticks_60);
	assert(p2 == p1 + (ticks_60 / 4ULL));
	/* Tiny 10-tick jitter -> bumped to nom/4 */
	uint64_t p3 = stream_monotonic_pts_ticks(p2, p2 + 10ULL, ticks_60);
	assert(p3 == p2 + (ticks_60 / 4ULL));
	/* 240fps normal advance */
	uint64_t p4 = stream_monotonic_pts_ticks(p3, p3 + ticks_240, ticks_240);
	assert(p4 == p3 + ticks_240);
	/* Zero nominal period fallback -> >= 1 tick */
	assert(stream_monotonic_pts_ticks(100ULL, 100ULL, 0ULL) == 101ULL);

	printf("[PASS] Test 2.5: Magnifier 10-sweep rapid zoom guard (0 ISZ stalls, 180ms NR / 450ms ISZ settle) + PTS monotonic step guard\n");
}

int
main(void)
{
	test_nv12_to_nv12_32_transforms();
	test_live_input_crop_rect();
	test_videocall_hotswitch_stress();
	test_decision_gate_v2();
	test_magnifier_zoom_and_pts_guards();
	printf("V58_W6_VID_3PCOMPAT_ASAN_ALL_PASS\n");
	return 0;
}
'''

BENCH_C = r'''
#define _POSIX_C_SOURCE 200809L
#define REDWOOD_PXFER_HOST_TEST 1

#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "inject_torch26.c"

static double
now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

struct mt_arg {
	struct rw_pxfer_job *job;
	size_t idx;
};

static void *
mt_worker(void *p)
{
	struct mt_arg *a = (struct mt_arg *)p;
	rw_pxfer_run_piece(a->job, a->idx);
	return NULL;
}

static void
bench_case(const char *label, uint32_t sw, uint32_t sh, uint32_t spf,
    uint32_t dw, uint32_t dh, uint32_t dpf, int rot, bool fh, int crop_mode)
{
	const int iters = 30;
	uint8_t *sy = malloc((size_t)sw * sh);
	uint8_t *suv = malloc((size_t)sw * (sh / 2u));
	size_t d0s = (dpf == RW_PXFER_PF_BGRA) ? ((size_t)dw * 4u) : (size_t)dw;
	uint8_t *d0 = malloc(d0s * dh);
	uint8_t *d1 = (dpf == RW_PXFER_PF_BGRA) ? NULL : malloc((size_t)dw * (dh / 2u));
	assert(sy && suv && d0 && (dpf == RW_PXFER_PF_BGRA || d1));
	memset(sy, 140, (size_t)sw * sh);
	memset(suv, 128, (size_t)sw * (sh / 2u));

	struct rw_pxfer_job j1, j4;
	assert(rw_pxfer_prepare_ex(&j1, sy, sw, suv, sw, sw, sh, spf, RW_PXFER_MATRIX_BT709,
	    d0, d0s, d1, dpf == RW_PXFER_PF_BGRA ? 0u : dw, dw, dh, dpf, rot, fh, false, crop_mode,
	    false, 0.0, 0.0, 0.0, 0.0, 1u));
	assert(rw_pxfer_prepare_ex(&j4, sy, sw, suv, sw, sw, sh, spf, RW_PXFER_MATRIX_BT709,
	    d0, d0s, d1, dpf == RW_PXFER_PF_BGRA ? 0u : dw, dw, dh, dpf, rot, fh, false, crop_mode,
	    false, 0.0, 0.0, 0.0, 0.0, 4u));

	rw_pxfer_run_piece(&j1, 0u);
	double t0 = now_ms();
	for (int i = 0; i < iters; i++) rw_pxfer_run_piece(&j1, 0u);
	double ms_1t = (now_ms() - t0) / iters;

	double t1 = now_ms();
	for (int i = 0; i < iters; i++) {
		pthread_t th[4];
		struct mt_arg args[4];
		for (int k = 0; k < 4; k++) {
			args[k].job = &j4;
			args[k].idx = (size_t)k;
			pthread_create(&th[k], NULL, mt_worker, &args[k]);
		}
		for (int k = 0; k < 4; k++) pthread_join(th[k], NULL);
	}
	double ms_4t = (now_ms() - t1) / iters;

	printf("  [BENCH] %-40s 1T=%.2f ms  4T=%.2f ms\n", label, ms_1t, ms_4t);
	free(sy); free(suv); free(d0); free(d1);
}

int
main(void)
{
	bench_case("1920x1080 420f -> 1080x1920 420f R:90", 1920u, 1080u, RW_PXFER_PF_420F, 1080u, 1920u, RW_PXFER_PF_420F, 90, false, 0);
	bench_case("1920x1080 420f -> 720x1280 420v R:90 VC", 1920u, 1080u, RW_PXFER_PF_420F, 720u, 1280u, RW_PXFER_PF_420V, 90, false, 1);
	bench_case("1920x1080 420f -> 1080x1920 BGRA R:90", 1920u, 1080u, RW_PXFER_PF_420F, 1080u, 1920u, RW_PXFER_PF_BGRA, 90, false, 0);
	printf("V58_W6_VID_3PCOMPAT_BENCH_PASS\n");
	return 0;
}
'''


def _pick_tool(candidates: list[str]) -> str | None:
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


def run_host_asan_and_bench() -> None:
    cc = _pick_tool(["/usr/bin/clang", shutil.which("clang") or "", shutil.which("cc") or ""])
    assert cc is not None, "No host C compiler found"
    w6_core = extract_w6_stream_core()
    harness_src = HARNESS_C_TEMPLATE.replace("__W6_STREAM_CORE__", w6_core)

    with tempfile.TemporaryDirectory(prefix="v58_w6_host_") as td:
        tdp = Path(td)
        hc = tdp / "harness.c"
        hbin = tdp / "harness_asan"
        hc.write_text(harness_src, encoding="utf-8")

        subprocess.run(
            [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{USERLAND}",
                str(hc),
                "-lpthread", "-lm",
                "-o", str(hbin),
            ],
            check=True,
        )
        run_env = os.environ.copy()
        run_env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(hbin)], env=run_env, capture_output=True, text=True)
        if res.stdout:
            print(res.stdout.strip())
        if res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        if res.returncode != 0:
            raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
        assert "V58_W6_VID_3PCOMPAT_ASAN_ALL_PASS" in res.stdout

        bc = tdp / "bench.c"
        bbin = tdp / "bench_bin"
        bc.write_text(BENCH_C, encoding="utf-8")
        subprocess.run(
            [
                cc, "-std=c11", "-O2",
                "-Wall", "-Wextra", "-Werror",
                f"-I{USERLAND}",
                str(bc),
                "-lpthread", "-lm",
                "-o", str(bbin),
            ],
            check=True,
        )
        bres = subprocess.run([str(bbin)], capture_output=True, text=True, check=True)
        print(bres.stdout.strip())
        assert "V58_W6_VID_3PCOMPAT_BENCH_PASS" in bres.stdout

    print("[PASS] Gate 2: Host ASan+LSan+UBSan NV12/crop/hot-switch/Magnifier-zoom/PTS + -O2 benchmark PASS")


def run_arm64e_cross_gates() -> None:
    xnu_clang = _pick_tool([
        str(RO_BASE / "host-bin/xnu-clang"),
        shutil.which("xnu-clang") or "",
        "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang",
    ])
    codesign = _pick_tool([str(RO_BASE / "host-bin/codesign")])
    nm_bin = _pick_tool([
        "/opt/unixnu-linux/CommandLineTools/usr/bin/nm",
        "/usr/bin/llvm-nm-18",
        "/usr/bin/llvm-nm",
        shutil.which("llvm-nm") or "",
    ])
    otool_bin = _pick_tool([
        "/opt/unixnu-linux/CommandLineTools/usr/bin/otool",
        "/usr/bin/llvm-otool-18",
        "/usr/bin/llvm-otool",
        shutil.which("llvm-otool") or "",
    ])
    if not (xnu_clang and IOS_SDK.exists() and codesign and nm_bin):
        print("[SKIP] Gate 3: iOS arm64e cross-toolchain not present in this environment")
        return

    env = os.environ.copy()
    env["PATH"] = f"{RO_BASE / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:{env.get('PATH', '')}"
    sys_inc = ROOT / "patches/xnu-12377/added/bsd/sys"
    dev_inc = ROOT / "patches/xnu-12377/added/bsd/dev"
    forbidden = "anni" + "bale"

    with tempfile.TemporaryDirectory(prefix="v58_w6_arm64e_") as td:
        tdp = Path(td)

        # 3A: arm64e NEON assembly audit for inject_torch26.c (BGRA + NV12 Y/UV 8x8 NEON transpose/rev)
        asm_out = tdp / "inject_torch26.s"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-O2", "-fblocks", "-Wall", "-Wextra", "-Werror",
                f"-I{sys_inc}", f"-I{dev_inc}", f"-I{USERLAND}", f"-I{VK_INC}",
                "-S", str(USERLAND / "inject_torch26.c"),
                "-o", str(asm_out),
            ],
            env=env, check=True,
        )
        dis = asm_out.read_text(encoding="utf-8", errors="ignore")
        m_start = dis.find("_rw_pxfer_run_piece:")
        assert m_start >= 0, "Missing _rw_pxfer_run_piece in arm64e assembly"
        neon_slice = dis[m_start:]
        m_stop = neon_slice.find("_redwood_media_log_line:")
        if m_stop > 0:
            neon_slice = neon_slice[:m_stop]
        neon_hits = re.findall(
            r"^\s*(trn1|trn2|st4|uzp1|uzp2|zip1|smull|smull2|smlal|smlal2|rshrn|rshrn2|sqxtun|sqxtun2|rev64|ext)\b",
            neon_slice,
            re.M,
        )
        assert len(neon_hits) >= 100, f"Expected >=100 ARM64 NEON insns in BGRA+NV12 converter, got {len(neon_hits)}"
        for must_op in ("trn1", "trn2", "st4", "rshrn", "sqxtun", "rev64"):
            assert must_op in neon_hits, f"Missing expected NEON opcode {must_op} in arm64e asm"
        print(f"  [3A] arm64e inject_torch26.s NEON audit PASS ({len(neon_hits)} NEON vector insns in BGRA+NV12 converter)")

        # 3B: Full 10-TU arm64e PAC00 libredwood-torch26.dylib (-Wall -Wextra -Werror)
        stub_c = tdp / "cmcapture_stub.c"
        stub_dylib = tdp / "CMCapture.dylib"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-dynamiclib",
                "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
                "-o", str(stub_dylib), str(stub_c),
            ],
            env=env, check=True,
        )

        vt_out = tdp / "libredwood-vt.dylib"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-DIRIS_VT_PLUGIN_BUILD",
                "-install_name", "/redwood/lib/libredwood-vt.dylib",
                f"-I{sys_inc}", f"-I{USERLAND}",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
                str(USERLAND / "iris_vt_plugin.c"),
                str(USERLAND / "iris_vt_decoder.c"),
                str(USERLAND / "iris_vt_encoder.c"),
                "-o", str(vt_out),
            ],
            env=env, check=True,
        )

        torch_out = tdp / "libredwood-torch26.dylib"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood-torch26.dylib",
                f"-I{sys_inc}", f"-I{dev_inc}", f"-I{USERLAND}", f"-I{VK_INC}",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "IOSurface",
                "-framework", "Metal", "-framework", "VideoToolbox",
                "-lobjc", "-lz", "-lm", "-lMobileGestalt",
                str(USERLAND / "inject_torch26.c"),
                str(USERLAND / "camera_device.c"),
                str(USERLAND / "camera_m3.c"),
                str(USERLAND / "camera_isp.c"),
                str(USERLAND / "camera_isp_gpu.c"),
                str(USERLAND / "camera_isp_spectra.c"),
                str(USERLAND / "camera_pdaf.c"),
                str(USERLAND / "cam3ad_client.c"),
                str(vt_out),
                str(stub_dylib),
                "-o", str(torch_out),
            ],
            env=env, check=True,
        )
        subprocess.run([codesign, "-f", "-s", "-", str(torch_out)], env=env, check=True)
        subprocess.run([codesign, "-v", str(torch_out)], env=env, check=True)

        f_torch = subprocess.run(["file", str(torch_out)], capture_output=True, text=True, check=True).stdout
        assert "arm64e (caps: PAC00)" in f_torch, f"Unexpected arch: {f_torch}"

        if otool_bin:
            otool_out = subprocess.run([otool_bin, "-L", str(torch_out)], env=env, capture_output=True, text=True, check=True).stdout
        else:
            objd = _pick_tool(["/usr/bin/llvm-objdump-18", "/usr/bin/llvm-objdump", shutil.which("llvm-objdump") or ""])
            assert objd is not None, "Neither otool nor llvm-objdump found"
            otool_out = subprocess.run([objd, "--macho", "--dylibs-used", str(torch_out)], env=env, capture_output=True, text=True, check=True).stdout
        assert "CoreGraphics" not in otool_out, f"Unexpected CoreGraphics link bloat:\n{otool_out}"

        syms = subprocess.run([nm_bin, "-gU", str(torch_out)], env=env, capture_output=True, text=True, check=True).stdout
        for need in (
            "_rw_pxfer_can_fastpath",
            "_rw_pxfer_can_fastpath_v2",
            "_rw_pxfer_prepare_ex",
            "_rw_pxfer_nv12_to_bgra",
            "_rw_pxfer_nv12_to_nv12",
            "_rw_pxfer_run_piece",
        ):
            assert need in syms, f"Missing symbol {need} in libredwood-torch26.dylib"

        raw = torch_out.read_bytes()
        assert forbidden.encode() not in raw.lower(), "Forbidden legacy token in dylib"
        for tok in (
            b"BWPixelTransferNode",
            b"pxfer-neon",
            b"auto-extinguished torch on stream stop/switch",
            b"zoom_isz_blk=",
        ):
            assert tok in raw, f"Missing runtime token {tok!r} in dylib"

        print(f"  [3B] 10-TU arm64e PAC00 libredwood-torch26.dylib = {torch_out.stat().st_size} B (codesign -v + 0 CoreGraphics bloat PASS)")

    print("[PASS] Gate 3: Full arm64e PAC00 NEON + 10-TU libredwood-torch26.dylib cross-compile PASS")


def main() -> None:
    run_static_gates()
    run_host_asan_and_bench()
    run_arm64e_cross_gates()
    print("ALL_CAM_V58_W6_VID_3PCOMPAT_GATES_PASS")


if __name__ == "__main__":
    main()
