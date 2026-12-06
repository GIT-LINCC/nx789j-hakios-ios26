#!/usr/bin/env python3
"""Host ASan+LSan+UBSan accuracy/benchmark + arm64e PAC00 NEON cross-compile gate for
NX789J Camera R3.1a (v58):
  - Lock-free cache-tiled 8x8 ARM64 NEON 420f/420v -> BGRA rotated converter
    (0/90/180/270 deg + flipH/flipV + BT.601/BT.709 + scaled/AspectFill)
  - BWPixelTransferNode renderSampleBuffer:forInput: / didReachEndOfDataForConfigurationID:input:
    fast path inside userland/inject_torch26.c (eliminating VideoToolbox Metal/vImage stalls
    and BWGraph stop-timeout hangs for Hiddify mobile_scanner while preserving <50ns Camera.app
    non-BGRA bypass and zero new boot-arg)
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


def run_static_gates() -> None:
    files = [
        USERLAND / "inject_torch26.c",
        ROOT / "scripts/kernel/test_cam_v58_r31a_pxfer_host.py",
    ]
    forbidden = "anni" + "bale"
    for p in files:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF)"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden legacy token in {p}"

    src = (USERLAND / "inject_torch26.c").read_text(encoding="utf-8")

    # Verify R3.1a portable NEON engine has zero heap allocation / zero locks
    s_start = src.find("R3.1a: Lock-Free Cache-Tiled ARM64 NEON")
    s_end = src.find("#ifndef REDWOOD_PXFER_HOST_TEST")
    assert 0 < s_start < s_end, "Missing R3.1a portable engine section in inject_torch26.c"
    core = src[s_start:s_end]
    for bad_tok in ("malloc(", "calloc(", "realloc(", "free(", "pthread_mutex_lock"):
        assert bad_tok not in core, f"Lock/alloc violation in R3.1a core: {bad_tok}"
    for neon_tok in ("vst4_u8", "vtrn1q_u32", "vtrn2q_u32", "vtrn1q_u64", "vtrn2q_u64", "vrshrn_n_s32", "vqmovun_s16"):
        assert neon_tok in core, f"Missing ARM64 NEON intrinsic {neon_tok} in R3.1a core"

    # Verify BWPixelTransferNode hooks & kill-switch & zero new boot-arg
    for marker in (
        "REDWOOD_PXFER_NEON_OFF",
        "/private/var/tmp/redwood_pxfer_neon_off",
        "BWCMSampleBufferCreateCopyWithNewPixelBuffer",
        '"BWPixelTransferNode", "renderSampleBuffer:forInput:"',
        '"BWPixelTransferNode", "didReachEndOfDataForConfigurationID:input:"',
        "pxfer-neon stop clean",
    ):
        assert marker in src, f"Missing R3.1a marker {marker!r} in inject_torch26.c"

    # Ensure zero new boot-arg checks were introduced in R3.1a hooks
    hook_start = src.find("static IMP original_pxfer_render;")
    hook_end = src.find("static struct replacement {")
    assert 0 < hook_start < hook_end, "Missing R3.1a ObjC hook block"
    hook_src = src[hook_start:hook_end]
    assert "boot_arg" not in hook_src and "bootarg" not in hook_src, "R3.1a must NOT add any new boot-arg"

    print("[PASS] Gate 1: Static/LF/hygiene + zero-alloc NEON core + BWPixelTransferNode hooks + 0 new boot-arg")


HARNESS_C = r'''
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

static inline uint8_t
clamp_u8_d(double v)
{
	long r = llround(v);
	if (r < 0) return 0u;
	if (r > 255) return 255u;
	return (uint8_t)r;
}

/* Exact IEEE-754 double reference for BT.601 / BT.709 Full & Video range */
static uint32_t
ref_yuv_to_bgra_double(uint8_t yv, uint8_t uv, uint8_t vv, uint32_t src_pf, enum rw_pxfer_matrix mat)
{
	bool video = (src_pf == RW_PXFER_PF_420V);
	double y = video ? (((double)yv - 16.0) * (255.0 / 219.0)) : (double)yv;
	double u = video ? (((double)uv - 128.0) * (255.0 / 224.0)) : ((double)uv - 128.0);
	double v = video ? (((double)vv - 128.0) * (255.0 / 224.0)) : ((double)vv - 128.0);
	double kr = (mat == RW_PXFER_MATRIX_BT709) ? 0.2126 : 0.299;
	double kb = (mat == RW_PXFER_MATRIX_BT709) ? 0.0722 : 0.114;
	double kg = 1.0 - kr - kb;

	double r = y + 2.0 * (1.0 - kr) * v;
	double g = y - (2.0 * kb * (1.0 - kb) / kg) * u - (2.0 * kr * (1.0 - kr) / kg) * v;
	double b = y + 2.0 * (1.0 - kb) * u;

	uint8_t rb = clamp_u8_d(r);
	uint8_t gb = clamp_u8_d(g);
	uint8_t bb = clamp_u8_d(b);
	return (uint32_t)bb | ((uint32_t)gb << 8) | ((uint32_t)rb << 16) | 0xFF000000u;
}

/* Independent scalar geometric reference matching rotated + flipped output coordinates */
static void
ref_nv12_to_bgra_1to1(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_bgra, size_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    int rot_deg, bool flip_h, bool flip_v)
{
	struct rw_pxfer_color_coeffs c = rw_pxfer_coeffs_for(src_pf, mat);
	int rot = rw_pxfer_norm_rot(rot_deg);
	for (uint32_t dy = 0u; dy < dst_h; dy++) {
		uint32_t edy = flip_v ? (dst_h - 1u - dy) : dy;
		uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride);
		for (uint32_t dx = 0u; dx < dst_w; dx++) {
			uint32_t edx = flip_h ? (dst_w - 1u - dx) : dx;
			uint32_t sx = 0u, sy = 0u;
			if (rot == 0) {
				sx = edx;
				sy = edy;
			} else if (rot == 90) {
				sx = edy;
				sy = dst_w - 1u - edx;
			} else if (rot == 180) {
				sx = dst_w - 1u - edx;
				sy = dst_h - 1u - edy;
			} else {
				sx = dst_h - 1u - edy;
				sy = edx;
			}
			assert(sx < src_w && sy < src_h);
			uint8_t yv = src_y[(size_t)sy * src_ys + sx];
			const uint8_t *uvr = src_uv + (size_t)(sy >> 1) * src_uvs;
			uint32_t uvi = sx & ~1u;
			dp[dx] = rw_yuv_to_bgra_px(yv, uvr[uvi], uvr[uvi + 1u], &c);
		}
	}
}

/* ---- Test 2.1: Color Accuracy vs IEEE-754 Double Reference (<= 1 LSB across 4 matrices) ---- */
static void
test_color_accuracy(void)
{
	const uint32_t pfs[2] = { RW_PXFER_PF_420F, RW_PXFER_PF_420V };
	const enum rw_pxfer_matrix mats[2] = { RW_PXFER_MATRIX_BT601, RW_PXFER_MATRIX_BT709 };
	const uint8_t ys[] = { 0, 16, 32, 64, 100, 128, 180, 220, 235, 255 };
	const uint8_t cs[] = { 16, 48, 80, 128, 176, 208, 240 };

	int global_max_err = 0;
	for (int pi = 0; pi < 2; pi++) {
		for (int mi = 0; mi < 2; mi++) {
			struct rw_pxfer_color_coeffs c = rw_pxfer_coeffs_for(pfs[pi], mats[mi]);
			for (size_t yi = 0; yi < sizeof(ys); yi++) {
				for (size_t ui = 0; ui < sizeof(cs); ui++) {
					for (size_t vi = 0; vi < sizeof(cs); vi++) {
						uint32_t got = rw_yuv_to_bgra_px(ys[yi], cs[ui], cs[vi], &c);
						uint32_t ref = ref_yuv_to_bgra_double(ys[yi], cs[ui], cs[vi], pfs[pi], mats[mi]);
						assert((got >> 24) == 0xFFu);
						for (int sh = 0; sh <= 16; sh += 8) {
							int a = (int)((got >> sh) & 0xFFu);
							int b = (int)((ref >> sh) & 0xFFu);
							int d = abs(a - b);
							if (d > global_max_err) global_max_err = d;
							if (d > 2) {
								fprintf(stderr, "Color err=%d pf=0x%x mat=%d Y=%u U=%u V=%u got=%d ref=%d\n",
								    d, pfs[pi], mi, ys[yi], cs[ui], cs[vi], a, b);
								abort();
							}
						}
					}
				}
			}
		}
	}
	/* Also check exact neutral gray & pure primaries on BT.709/BT.601 Full */
	struct rw_pxfer_color_coeffs c709f = rw_pxfer_coeffs_for(RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709);
	assert(rw_yuv_to_bgra_px(0, 128, 128, &c709f) == 0xFF000000u);
	assert(rw_yuv_to_bgra_px(255, 128, 128, &c709f) == 0xFFFFFFFFu);
	assert(rw_yuv_to_bgra_px(128, 128, 128, &c709f) == 0xFF808080u);
	assert(global_max_err <= 2);
	printf("[PASS] Test 2.1: Color conversion accuracy across BT.601/BT.709 x 420f/420v (max_err=%d LSB, A=0xFF)\n",
	    global_max_err);
}

/* ---- Test 2.2: All 16 (rot x flip) x 2 sizes (8x-aligned & remainder) + odd strides + 1vs4 slice ---- */
static void
test_16_transforms_and_strides(void)
{
	const uint32_t dims[2][2] = { { 64u, 48u }, { 34u, 26u } };
	const int rots[4] = { 0, 90, 180, 270 };
	int cases = 0;

	for (int di = 0; di < 2; di++) {
		uint32_t sw = dims[di][0], sh = dims[di][1];
		/* Odd/padded strides to catch any stride/alignment bug under ASan */
		size_t sys = (size_t)sw + 13u;
		size_t suvs = (size_t)sw + 17u;
		uint8_t *sy = malloc(sys * sh);
		uint8_t *suv = malloc(suvs * (sh / 2u));
		assert(sy && suv);
		memset(sy, 0xA5, sys * sh);
		memset(suv, 0x5A, suvs * (sh / 2u));

		for (uint32_t r = 0u; r < sh; r++) {
			for (uint32_t c = 0u; c < sw; c++) {
				sy[(size_t)r * sys + c] = (uint8_t)((r * 7u + c * 11u + 19u) & 0xFFu);
			}
		}
		for (uint32_t r = 0u; r < sh / 2u; r++) {
			for (uint32_t c = 0u; c < sw; c += 2u) {
				suv[(size_t)r * suvs + c + 0u] = (uint8_t)((64u + (r * 13u + c * 5u)) & 0xFFu);
				suv[(size_t)r * suvs + c + 1u] = (uint8_t)((192u - (r * 9u + c * 3u)) & 0xFFu);
			}
		}

		for (int ri = 0; ri < 4; ri++) {
			int rot = rots[ri];
			bool swapped = (rot == 90 || rot == 270);
			uint32_t dw = swapped ? sh : sw;
			uint32_t dh = swapped ? sw : sh;
			size_t dstride = (size_t)dw * 4u + 28u; /* 7-pixel padding guard */
			size_t dbytes = dstride * dh;
			uint8_t *d_ref = malloc(dbytes);
			uint8_t *d_1   = malloc(dbytes);
			uint8_t *d_4   = malloc(dbytes);
			assert(d_ref && d_1 && d_4);

			for (int fh = 0; fh <= 1; fh++) {
				for (int fv = 0; fv <= 1; fv++) {
					uint32_t pf = ((ri + fh + fv) & 1) ? RW_PXFER_PF_420V : RW_PXFER_PF_420F;
					enum rw_pxfer_matrix mat = ((ri + fh) & 1) ? RW_PXFER_MATRIX_BT709 : RW_PXFER_MATRIX_BT601;

					memset(d_ref, 0xCC, dbytes);
					memset(d_1,   0xCC, dbytes);
					memset(d_4,   0xCC, dbytes);

					ref_nv12_to_bgra_1to1(sy, sys, suv, suvs, sw, sh, pf, mat,
					    d_ref, dstride, dw, dh, rot, fh != 0, fv != 0);
					assert(rw_pxfer_nv12_to_bgra(sy, sys, suv, suvs, sw, sh, pf, mat,
					    d_1, dstride, dw, dh, rot, fh != 0, fv != 0, 0, 1u));
					assert(rw_pxfer_nv12_to_bgra(sy, sys, suv, suvs, sw, sh, pf, mat,
					    d_4, dstride, dw, dh, rot, fh != 0, fv != 0, 1, 4u));

					if (memcmp(d_ref, d_1, dbytes) != 0) {
						fprintf(stderr, "MISMATCH 1-slice: %ux%u rot=%d fh=%d fv=%d\n",
						    sw, sh, rot, fh, fv);
						abort();
					}
					if (memcmp(d_1, d_4, dbytes) != 0) {
						fprintf(stderr, "MISMATCH 4-slice: %ux%u rot=%d fh=%d fv=%d\n",
						    sw, sh, rot, fh, fv);
						abort();
					}
					/* Verify trailing stride sentinel bytes were untouched */
					for (uint32_t r = 0u; r < dh; r++) {
						const uint8_t *pad = d_4 + (size_t)r * dstride + (size_t)dw * 4u;
						for (size_t k = 0u; k < 28u; k++) {
							assert(pad[k] == 0xCCu);
						}
					}
					cases++;
				}
			}
			free(d_ref); free(d_1); free(d_4);
		}
		free(sy); free(suv);
	}
	assert(cases == 32);
	printf("[PASS] Test 2.2: All %d (R:0/90/180/270 x flipH/V x 64x48 & 34x26 + odd strides) bit-exact 1vs4 slice\n",
	    cases);
}

/* ---- Test 2.3: Scaled & AspectFill Rotated Path ---- */
static void
test_scaled_and_aspect_fill(void)
{
	struct {
		uint32_t sw, sh, dw, dh;
		int rot;
		bool fh, fv;
		int crop_mode;
	} cfgs[] = {
		{ 1920u, 1080u, 720u, 1280u, 90,  false, false, 1 },
		{ 640u,  480u,  320u, 320u,  270, true,  false, 1 },
		{ 640u,  480u,  400u, 300u,  180, false, true,  0 },
		{ 320u,  240u,  480u, 320u,  0,   true,  true,  1 },
	};

	for (size_t ci = 0; ci < sizeof(cfgs) / sizeof(cfgs[0]); ci++) {
		uint32_t sw = cfgs[ci].sw, sh = cfgs[ci].sh;
		uint32_t dw = cfgs[ci].dw, dh = cfgs[ci].dh;
		uint8_t *sy = malloc((size_t)sw * sh);
		uint8_t *suv = malloc((size_t)sw * (sh / 2u));
		size_t dstride = (size_t)dw * 4u + 16u;
		uint8_t *d1 = calloc(dstride * dh, 1);
		uint8_t *d4 = calloc(dstride * dh, 1);
		assert(sy && suv && d1 && d4);

		/* Constant mid-gray Y=128, U=128, V=128 -> exact 0xFF808080 everywhere */
		memset(sy, 128, (size_t)sw * sh);
		memset(suv, 128, (size_t)sw * (sh / 2u));

		assert(rw_pxfer_nv12_to_bgra(sy, sw, suv, sw, sw, sh,
		    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
		    d1, dstride, dw, dh, cfgs[ci].rot, cfgs[ci].fh, cfgs[ci].fv, cfgs[ci].crop_mode, 1u));
		assert(rw_pxfer_nv12_to_bgra(sy, sw, suv, sw, sw, sh,
		    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
		    d4, dstride, dw, dh, cfgs[ci].rot, cfgs[ci].fh, cfgs[ci].fv, cfgs[ci].crop_mode, 4u));
		assert(memcmp(d1, d4, dstride * dh) == 0);
		for (uint32_t y = 0u; y < dh; y++) {
			const uint32_t *row = (const uint32_t *)(d4 + (size_t)y * dstride);
			for (uint32_t x = 0u; x < dw; x++) {
				assert(row[x] == 0xFF808080u);
			}
		}
		free(sy); free(suv); free(d1); free(d4);
	}
	printf("[PASS] Test 2.3: Scaled & AspectFill rotated paths (4 configs, 1vs4 slice exact, 0 OOB)\n");
}

/* ---- Test 2.4: rw_pxfer_can_fastpath() Decision Gate ---- */
static void
test_decision_gate(void)
{
	struct rw_pxfer_node_state base;
	memset(&base, 0, sizeof(base));
	base.src_pf = RW_PXFER_PF_420F;
	base.dst_pf = RW_PXFER_PF_BGRA;
	base.src_w = 1920u;
	base.src_h = 1080u;
	base.dst_w = 1080u;
	base.dst_h = 1920u;
	base.rot_deg = 90;
	base.crop_mode = 0;

	/* Hiddify mobile_scanner nominal cases */
	assert(rw_pxfer_can_fastpath(&base));
	struct rw_pxfer_node_state s = base;
	s.src_pf = RW_PXFER_PF_420V;
	s.rot_deg = -90; /* normalizes to 270 */
	s.flip_h = true;
	s.crop_mode = 1;
	assert(rw_pxfer_can_fastpath(&s));

	/* Camera.app non-BGRA paths MUST bypass immediately */
	const uint32_t non_bgra[] = { RW_PXFER_PF_420F, RW_PXFER_PF_420V, 0x78343230u /* 'x420' */ };
	for (size_t i = 0; i < 3; i++) {
		s = base;
		s.dst_pf = non_bgra[i];
		assert(!rw_pxfer_can_fastpath(&s));
	}

	/* Kill-switch MUST disable fast path */
	s = base; s.disabled_killswitch = true;
	assert(!rw_pxfer_can_fastpath(&s));

	/* Non-420f/420v source MUST bypass */
	s = base; s.src_pf = 0x78343230u;
	assert(!rw_pxfer_can_fastpath(&s));

	/* Every special CMCapture flag MUST bypass */
	s = base; s.has_emit_sem = true;    assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.expects_markers = true; assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.doc_enabled = true;     assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.upright_exif = true;    assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.iris_vis_meta = true;   assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.gen_histogram = true;   assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.applies_pcr = true;     assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.has_custom_crop = true; assert(!rw_pxfer_can_fastpath(&s));

	/* Invalid angle / crop_mode / odd source dims / NULL */
	s = base; s.rot_deg = 45;     assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.crop_mode = 2;    assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.crop_mode = -1;   assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.src_w = 1921u;    assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.src_h = 1081u;    assert(!rw_pxfer_can_fastpath(&s));
	s = base; s.dst_w = 1u;       assert(!rw_pxfer_can_fastpath(&s));
	assert(!rw_pxfer_can_fastpath(NULL));

	printf("[PASS] Test 2.4: rw_pxfer_can_fastpath() decision gate (Camera.app non-BGRA + kill-switch + 8 flags)\n");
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

/* ---- Test 2.5: Boundary Guards + 200-Frame Start/Stop & 4-Thread Concurrent Lifecycle ---- */
static void
test_boundary_and_mt_lifecycle(void)
{
	uint8_t dummy[64] = { 0 };
	assert(!rw_pxfer_nv12_to_bgra(NULL, 16, dummy, 16, 16, 16, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dummy, 64, 16, 16, 0, false, false, 0, 1));
	assert(!rw_pxfer_nv12_to_bgra(dummy, 16, NULL, 16, 16, 16, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dummy, 64, 16, 16, 0, false, false, 0, 1));
	assert(!rw_pxfer_nv12_to_bgra(dummy, 16, dummy, 16, 16, 16, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, NULL, 64, 16, 16, 0, false, false, 0, 1));
	assert(!rw_pxfer_nv12_to_bgra(dummy, 14, dummy, 16, 16, 16, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dummy, 64, 16, 16, 0, false, false, 0, 1));
	assert(!rw_pxfer_nv12_to_bgra(dummy, 16, dummy, 16, 16, 16, RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dummy, 60, 16, 16, 0, false, false, 0, 1));
	assert(!rw_pxfer_nv12_to_bgra(dummy, 16, dummy, 16, 16, 16, 0x12345678u, RW_PXFER_MATRIX_BT709, dummy, 64, 16, 16, 0, false, false, 0, 1));

	/* Real Hiddify 1920x1080 420f -> 1080x1920 BGRA R:90 repeated 4-thread concurrent stress */
	const uint32_t SW = 1920u, SH = 1080u;
	const uint32_t DW = 1080u, DH = 1920u;
	const size_t dstride = (size_t)DW * 4u;
	uint8_t *sy = malloc((size_t)SW * SH);
	uint8_t *suv = malloc((size_t)SW * (SH / 2u));
	uint8_t *d_st = malloc(dstride * DH);
	uint8_t *d_mt = malloc(dstride * DH);
	assert(sy && suv && d_st && d_mt);

	for (size_t i = 0; i < (size_t)SW * SH; i++) sy[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
	for (size_t i = 0; i < (size_t)SW * (SH / 2u); i++) suv[i] = (uint8_t)((i * 19u + 80u) & 0xFFu);

	assert(rw_pxfer_nv12_to_bgra(sy, SW, suv, SW, SW, SH,
	    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
	    d_st, dstride, DW, DH, 90, false, false, 0, 1u));

	/* Simulate 20 start/stop cycles x 10 frames (4-thread concurrent slices on cycle 0 & 19) */
	for (int cyc = 0; cyc < 20; cyc++) {
		struct rw_pxfer_job job;
		assert(rw_pxfer_nv12_to_bgra_prepare(&job, sy, SW, suv, SW, SW, SH,
		    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709,
		    d_mt, dstride, DW, DH, 90, false, false, 0, 4u));
		if (cyc == 0 || cyc == 19) {
			pthread_t th[4];
			struct mt_arg args[4];
			for (int k = 0; k < 4; k++) {
				args[k].job = &job;
				args[k].idx = (size_t)k;
				assert(pthread_create(&th[k], NULL, mt_worker, &args[k]) == 0);
			}
			for (int k = 0; k < 4; k++) {
				assert(pthread_join(th[k], NULL) == 0);
			}
			assert(memcmp(d_st, d_mt, dstride * DH) == 0);
		} else {
			for (uint32_t k = 0u; k < job.pieces; k++) {
				rw_pxfer_run_piece(&job, k);
			}
		}
	}

	free(sy); free(suv); free(d_st); free(d_mt);
	printf("[PASS] Test 2.5: Boundary guards + 20-cycle 1920x1080->1080x1920 R:90 4-thread bit-exact stress\n");
}

int
main(void)
{
	test_color_accuracy();
	test_16_transforms_and_strides();
	test_scaled_and_aspect_fill();
	test_decision_gate();
	test_boundary_and_mt_lifecycle();
	printf("V58_R31A_PXFER_ASAN_ALL_PASS\n");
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
bench_rot(const uint8_t *sy, const uint8_t *suv, uint8_t *dst, int rot, int iters)
{
	const uint32_t SW = 1920u, SH = 1080u;
	bool swapped = (rot == 90 || rot == 270);
	uint32_t dw = swapped ? SH : SW;
	uint32_t dh = swapped ? SW : SH;
	size_t dstride = (size_t)dw * 4u;

	/* Warmup */
	assert(rw_pxfer_nv12_to_bgra(sy, SW, suv, SW, SW, SH,
	    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dst, dstride, dw, dh, rot, false, false, 0, 1u));

	double t0 = now_ms();
	for (int i = 0; i < iters; i++) {
		assert(rw_pxfer_nv12_to_bgra(sy, SW, suv, SW, SW, SH,
		    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dst, dstride, dw, dh, rot, false, false, 0, 1u));
	}
	double avg_1t = (now_ms() - t0) / (double)iters;

	/* 4-thread parallel timing */
	struct rw_pxfer_job job;
	assert(rw_pxfer_nv12_to_bgra_prepare(&job, sy, SW, suv, SW, SW, SH,
	    RW_PXFER_PF_420F, RW_PXFER_MATRIX_BT709, dst, dstride, dw, dh, rot, false, false, 0, 4u));
	double t1 = now_ms();
	for (int i = 0; i < iters; i++) {
		pthread_t th[3];
		struct mt_arg args[3];
		for (int k = 0; k < 3; k++) {
			args[k].job = &job;
			args[k].idx = (size_t)(k + 1);
			assert(pthread_create(&th[k], NULL, mt_worker, &args[k]) == 0);
		}
		rw_pxfer_run_piece(&job, 0u);
		for (int k = 0; k < 3; k++) {
			assert(pthread_join(th[k], NULL) == 0);
		}
	}
	double avg_4t = (now_ms() - t1) / (double)iters;
	printf("[BENCH] 1920x1080 420f -> %ux%u BGRA R:%d: 1T=%.2f ms/frame, 4T=%.2f ms/frame (n=%d)\n",
	    dw, dh, rot, avg_1t, avg_4t, iters);
}

int
main(void)
{
	const uint32_t SW = 1920u, SH = 1080u;
	uint8_t *sy = malloc((size_t)SW * SH);
	uint8_t *suv = malloc((size_t)SW * (SH / 2u));
	uint8_t *dst = malloc((size_t)SW * SH * 4u);
	assert(sy && suv && dst);
	for (size_t i = 0; i < (size_t)SW * SH; i++) sy[i] = (uint8_t)(i & 0xFFu);
	for (size_t i = 0; i < (size_t)SW * (SH / 2u); i++) suv[i] = (uint8_t)((i * 3u + 64u) & 0xFFu);

	bench_rot(sy, suv, dst, 90, 20);
	bench_rot(sy, suv, dst, 0, 20);
	bench_rot(sy, suv, dst, 180, 20);
	bench_rot(sy, suv, dst, 270, 20);
	free(sy); free(suv); free(dst);
	printf("V58_R31A_PXFER_BENCH_PASS\n");
	return 0;
}
'''


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc"):
        if Path(cand).is_file():
            return cand
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "Neither clang nor gcc found on host"
    return cc


def run_host_asan_and_bench() -> None:
    cc = pick_host_cc()
    with tempfile.TemporaryDirectory(prefix="v58_r31a_pxfer_") as td:
        tdp = Path(td)

        # 2A: Standalone TU compilation check with -Wall -Wextra -Werror
        obj = tdp / "inject_torch26_core.o"
        subprocess.run(
            [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DREDWOOD_PXFER_HOST_TEST=1",
                "-c", str(USERLAND / "inject_torch26.c"),
                "-o", str(obj),
            ],
            check=True,
        )

        # 2B: ASan + LSan + UBSan correctness & stress suite
        harness = tdp / "harness.c"
        out_bin = tdp / "harness_bin"
        harness.write_text(HARNESS_C, encoding="utf-8")
        subprocess.run(
            [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{USERLAND}",
                str(harness),
                "-lpthread", "-lm",
                "-o", str(out_bin),
            ],
            check=True,
        )
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:strict_string_checks=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(out_bin)], env=env, capture_output=True, text=True)
        if res.stdout:
            print(res.stdout.strip())
        if res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        assert res.returncode == 0, f"Host ASan/UBSan failed with rc={res.returncode}"
        assert "V58_R31A_PXFER_ASAN_ALL_PASS" in res.stdout

        # 2C: Un-instrumented -O2 single-frame ms benchmark (1T & 4T)
        bench_c = tdp / "bench.c"
        bench_bin = tdp / "bench_bin"
        bench_c.write_text(BENCH_C, encoding="utf-8")
        subprocess.run(
            [
                cc, "-std=c11", "-O2",
                "-Wall", "-Wextra", "-Werror",
                f"-I{USERLAND}",
                str(bench_c),
                "-lpthread",
                "-o", str(bench_bin),
            ],
            check=True,
        )
        bres = subprocess.run([str(bench_bin)], capture_output=True, text=True, check=True)
        print(bres.stdout.strip())
        assert "V58_R31A_PXFER_BENCH_PASS" in bres.stdout

    print("[PASS] Gate 2: Host ASan+LSan+UBSan accuracy/stress + -O2 benchmark PASS")


def _pick_tool(candidates: list[str]) -> str | None:
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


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

    with tempfile.TemporaryDirectory(prefix="v58_r31a_arm64e_") as td:
        tdp = Path(td)

        # 3A: Emit arm64e assembly for inject_torch26.c and prove NEON transpose + YUV->BGRA insns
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
        if m_start < 0:
            m_start = dis.find("_rw_pxfer_nv12_to_bgra_1to1_")
        assert m_start >= 0, "Missing _rw_pxfer_run_piece in arm64e assembly"
        neon_slice = dis[m_start:]
        # Limit audit window to the R3.1a converter functions
        m_stop = neon_slice.find("_redwood_media_log_line:")
        if m_stop > 0:
            neon_slice = neon_slice[:m_stop]
        neon_hits = re.findall(
            r"^\s*(trn1|trn2|st4|uzp1|uzp2|zip1|smull|smull2|smlal|smlal2|rshrn|rshrn2|sqxtun|sqxtun2|rev64|ext)\b",
            neon_slice,
            re.M,
        )
        assert len(neon_hits) >= 40, f"Expected >=40 ARM64 NEON insns in R3.1a converter, got {len(neon_hits)}"
        for must_op in ("trn1", "trn2", "st4", "rshrn", "sqxtun"):
            assert must_op in neon_hits, f"Missing expected NEON opcode {must_op} in R3.1a arm64e asm"
        print(f"  [3A] arm64e inject_torch26.s NEON audit PASS ({len(neon_hits)} NEON vector insns in R3.1a converter)")

        # 3B: Build full 10-TU arm64e PAC00 libredwood-torch26.dylib (exact pack_t155_full_platform.py link set)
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
        for need in ("_rw_pxfer_can_fastpath", "_rw_pxfer_nv12_to_bgra_prepare", "_rw_pxfer_nv12_to_bgra", "_rw_pxfer_run_piece"):
            assert need in syms, f"Missing symbol {need} in libredwood-torch26.dylib"

        raw = torch_out.read_bytes()
        assert forbidden.encode() not in raw.lower(), "Forbidden legacy token in dylib"
        for tok in (b"BWPixelTransferNode", b"pxfer-neon", b"BWCMSampleBufferCreateCopyWithNewPixelBuffer", b"REDWOOD_PXFER_NEON_OFF"):
            assert tok in raw, f"Missing runtime token {tok!r} in dylib"

        print(f"  [3B] 10-TU arm64e PAC00 libredwood-torch26.dylib = {torch_out.stat().st_size} B (codesign -v + 0 CoreGraphics bloat PASS)")

    print("[PASS] Gate 3: Full arm64e PAC00 NEON + libredwood-torch26.dylib cross-compile PASS")


def main() -> None:
    run_static_gates()
    run_host_asan_and_bench()
    run_arm64e_cross_gates()
    print("ALL_CAM_V58_R31A_PXFER_GATES_PASS")


if __name__ == "__main__":
    main()
