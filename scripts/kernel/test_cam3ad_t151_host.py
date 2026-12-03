#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Trial-151 cam3ad IPC, 64x48 14-bit AWBBG extraction,
and OV50E40 stock AEC exposure quantization (30fps/20fps low-light + 60/120fps HFR lock)."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TEST_C = r'''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_client.h"

static void
pack_raw10_row(uint8_t *dst, const uint16_t *px, uint32_t w)
{
	for (uint32_t x = 0; x + 3u < w; x += 4u) {
		uint16_t p0 = px[x + 0u] & 0x3ffu;
		uint16_t p1 = px[x + 1u] & 0x3ffu;
		uint16_t p2 = px[x + 2u] & 0x3ffu;
		uint16_t p3 = px[x + 3u] & 0x3ffu;
		dst[0] = (uint8_t)(p0 >> 2);
		dst[1] = (uint8_t)(p1 >> 2);
		dst[2] = (uint8_t)(p2 >> 2);
		dst[3] = (uint8_t)(p3 >> 2);
		dst[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		dst += 5;
	}
}

static void
test_awbbg_rggb_and_saturation(void)
{
	const uint32_t W = 4096u, H = 3072u, STRIDE = 5120u, BL = 64u;
	uint8_t *raw = calloc((size_t)H * STRIDE, 1);
	uint16_t *line0 = malloc(W * sizeof(uint16_t));
	uint16_t *line1 = malloc(W * sizeof(uint16_t));
	assert(raw && line0 && line1);

	/* Fill left half (cx 0..31) with clean RGGB (R=264, Gr=464, Gb=464, B=314 -> above BL: 200, 400, 400, 250).
	 * Fill right half (cx 32..63) with saturated R=1020 so every quad counts into sat_cnt! */
	for (uint32_t x = 0; x < W; x += 2u) {
		if (x < W / 2u) {
			line0[x + 0u] = 264u; line0[x + 1u] = 464u;
			line1[x + 0u] = 464u; line1[x + 1u] = 314u;
		} else {
			line0[x + 0u] = 1020u; line0[x + 1u] = 500u;
			line1[x + 0u] = 500u;  line1[x + 1u] = 500u;
		}
	}
	for (uint32_t y = 0; y < H; y += 2u) {
		pack_raw10_row(raw + (size_t)y * STRIDE, line0, W);
		pack_raw10_row(raw + (size_t)(y + 1u) * STRIDE, line1, W);
	}

	cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS];
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 0u /* RGGB */, BL, grid);

	/* Check left half cell (cy=24, cx=10) */
	const cam3ad_bg_cell_t *cl = &grid[24u * 64u + 10u];
	assert(cl->valid_cnt == 1024u);
	assert(cl->sat_cnt == 0u);
	assert(cl->r_sum  == (200u << 4) * 1024u);
	assert(cl->gr_sum == (400u << 4) * 1024u);
	assert(cl->gb_sum == (400u << 4) * 1024u);
	assert(cl->b_sum  == (250u << 4) * 1024u);

	/* Check right half saturated cell (cy=24, cx=40) */
	const cam3ad_bg_cell_t *cr = &grid[24u * 64u + 40u];
	assert(cr->valid_cnt == 0u);
	assert(cr->sat_cnt == 1024u);
	assert(cr->r_sum == 0u && cr->gr_sum == 0u);

	/* Check BGGR bayer mapping swaps R and B cleanly */
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 3u /* BGGR */, BL, grid);
	assert(grid[24u * 64u + 10u].b_sum == (200u << 4) * 1024u);
	assert(grid[24u * 64u + 10u].r_sum == (250u << 4) * 1024u);

	/* Check black-level clamping (values < BL clamp to 0 without unsigned underflow) */
	memset(raw, 0, (size_t)H * STRIDE);
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 0u, BL, grid);
	assert(grid[0].valid_cnt == 1024u);
	assert(grid[0].r_sum == 0u && grid[0].b_sum == 0u && grid[0].gr_sum == 0u && grid[0].gb_sum == 0u);

	free(line1);
	free(line0);
	free(raw);
	printf("  [PASS] cam3ad_extract_awbbg_raw10 (RGGB/BGGR/14-bit/sat/black-clamp/1024-quads)\n");
}

static void
test_exposure_quantization(void)
{
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u;
	f.line_ns = 5333u;
	f.frame_lines_min = 6250u;
	f.frame_lines_max = 65534u;
	f.margin = 16u;
	f.gain_unity = 256u;
	f.gain_max = 16320u; /* 63.75x */
	f.exposure_lines = 3125u;
	f.gain = 768u;
	f.frame_lines = 6250u;

	uint32_t lines = 0, gain = 0, vts = 0;
	float dg = 0.0f;

	/* 1. Standard 30fps indoor exposure: 33.0ms @ 4.0x */
	bool chg = cam3ad_quantize_exposure(33000000ULL, 4.0f, 1.0f, &f, 0u, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines == 6188u); /* 33000000 / 5333 = 6187.89 */
	assert(gain == 1024u);
	assert(vts == 0u); /* <= fast (6234), stays 30fps */
	assert(fabsf(dg - 1.0f) < 1e-4f);

	/* 2. Low-light 20fps extension (50ms @ 18.256x, matching Stock Android camx_r1_filtered.log) */
	chg = cam3ad_quantize_exposure(50000000ULL, 18.256f, 1.0f, &f, 0u, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines == 9359u); /* def_longest=9375, -margin 16 = 9359 */
	assert(vts == 9375u);   /* 20.00 fps exact! */
	assert(gain >= 4670u && gain <= 4690u);
	assert(fabsf(dg - 1.0f) < 1e-4f);

	/* 3. HFR 60fps lock (max_frame_lines = frame_lines_min): excess shutter converts to analog gain */
	f.line_ns = 3160u;
	f.frame_lines_min = 5274u;
	f.frame_lines = 5274u;
	chg = cam3ad_quantize_exposure(33000000ULL, 2.0f, 1.0f, &f, f.frame_lines_min, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines == 5258u); /* clamped to 5274 - 16 */
	assert(vts == 0u);      /* VTS locked at 60fps! */
	assert(gain > 1000u && gain < 1040u); /* ~3.97x gain preserves total EV! */

	/* 4. Deadband hysteresis: <=1.5% delta at current lines/gain returns false */
	f.exposure_lines = lines;
	f.gain = gain;
	uint64_t same_ns = (uint64_t)lines * f.line_ns;
	float same_g = (float)gain / (float)f.gain_unity;
	chg = cam3ad_quantize_exposure(same_ns, same_g * 1.005f, 1.0f, &f, f.frame_lines_min, &lines, &gain, &vts, &dg);
	assert(chg == false);

	/* 5. Extreme dark: analog caps at 63.75x, digital caps at 1.25x */
	chg = cam3ad_quantize_exposure(50000000ULL, 100.0f, 2.0f, &f, f.frame_lines_min, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(gain == f.gain_max);
	assert(fabsf(dg - 1.25f) < 1e-4f);

	printf("  [PASS] cam3ad_quantize_exposure (30fps/20fps/HFR-lock/hysteresis/digital-cap)\n");
}

int
main(void)
{
	printf("=== Host ASan+UBSan Suite: cam3ad IPC & 3A Client (t151) ===\n");
	assert(sizeof(cam3ad_bg_cell_t) == 20u);
	assert(sizeof(cam3ad_msg_hdr_t) == 16u);
	test_awbbg_rggb_and_saturation();
	test_exposure_quantization();
	printf("TEST_CAM3AD_T151_HOST_PASS\n");
	return 0;
}
'''


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="cam3ad_host_") as td:
        stub_sys = Path(td) / "sys"
        stub_sys.mkdir()
        (stub_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IO(g,n) ((unsigned long)(((g)<<8)|(n)))\n"
            "#define _IOR(g,n,t) _IO(g,n)\n#define _IOW(g,n,t) _IO(g,n)\n#define _IOWR(g,n,t) _IO(g,n)\n"
            "#endif\n",
            encoding="utf-8",
        )
        src = Path(td) / "test_cam3ad_host.c"
        exe = Path(td) / "test_cam3ad_host"
        src.write_text(TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{td}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(src),
            str(repo / "userland/cam3ad_client.c"),
            "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
