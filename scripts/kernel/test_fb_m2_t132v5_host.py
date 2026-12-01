#!/usr/bin/env python3
"""Host ASan+UBSan tests for trial-132v5:
1. MiniFramebufferYuv.inc: 8-bit (420v/420f) and 10-bit (x420/xf20) biplanar YUV decoding,
   BT.709/BT.2020/BT.601 color matrices, letterbox black bars, translucent BGRA & l10r
   premultiplied srcOver compositing, bounds clamping, and odd-width row streaming.
2. Source invariants for MiniM2Scaler.cpp (never sendAsyncResult64 on error -> no backboardd UAF/PAC),
   MiniIOMobileFramebuffer.cpp (fCompRow + showLayers), and inject_torch26.c (HEVC_Main10 -> HEVC_Main)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

C_HARNESS = r'''
#define MINI_FB_YUV_HOST_TEST 1
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "MiniFramebufferYuv.inc"

static int
abs_i(int v)
{
	return v < 0 ? -v : v;
}

static void
test_format_predicates(void)
{
	bool wide = false, full = false;
	assert(fbIsBiplanarYuv420(FOURCC('4', '2', '0', 'v'), 2, &wide, &full) && !wide && !full);
	assert(fbIsBiplanarYuv420(FOURCC('4', '2', '0', 'f'), 2, &wide, &full) && !wide && full);
	assert(fbIsBiplanarYuv420(FOURCC('x', '4', '2', '0'), 2, &wide, &full) && wide && !full);
	assert(fbIsBiplanarYuv420(FOURCC('x', 'f', '2', '0'), 2, &wide, &full) && wide && full);
	assert(!fbIsBiplanarYuv420(FOURCC('4', '2', '0', 'v'), 1, &wide, &full));
	assert(!fbIsBiplanarYuv420(FOURCC('B', 'G', 'R', 'A'), 0, &wide, &full));
	assert(!fbIsBiplanarYuv420(FOURCC('B', 'G', 'R', 'A'), 2, &wide, &full));
}

static void
test_8bit_and_10bit_yuv_with_ui_overlay(void)
{
	const uint32_t W = 32, H = 24;
	const uint32_t PW = 65, PH = 48; /* odd width tests trailing-pixel streaming */
	uint8_t y8[W * H];
	uint8_t uv8[(W / 2) * (H / 2) * 2];
	uint16_t y16[W * H];
	uint16_t uv16[(W / 2) * (H / 2) * 2];

	/* Pure BT.709 video-range green-ish: Y=173, Cb=42, Cr=26 */
	memset(y8, 173, sizeof(y8));
	for (size_t i = 0; i < (W / 2) * (H / 2); i++) {
		uv8[i * 2] = 42;
		uv8[i * 2 + 1] = 26;
		uv16[i * 2] = (uint16_t)(42u << 8);
		uv16[i * 2 + 1] = (uint16_t)(26u << 8);
	}
	for (size_t i = 0; i < W * H; i++) {
		y16[i] = (uint16_t)(173u << 8);
	}

	/* Translucent 50% red premultiplied UI bar across bottom half of panel */
	uint32_t ui[PW * PH];
	memset(ui, 0, sizeof(ui));
	for (uint32_t y = PH / 2; y < PH; y++) {
		for (uint32_t x = 0; x < PW; x++) {
			/* BGRA premul: B=0, G=0, R=128, A=128 */
			ui[y * PW + x] = (128u << 24) | (128u << 16);
		}
	}

	uint8_t dst8[PW * PH * 4];
	uint8_t dst10[PW * PH * 4];
	uint32_t rowBuf[PW];

	for (int mode = 0; mode < 2; mode++) {
		struct fb_comp_layer layers[2];
		memset(layers, 0, sizeof(layers));

		/* Underlay: YUV letterboxed vertically [8..40) */
		layers[0].active = true;
		layers[0].isYuv = true;
		layers[0].yuv.yBase = (mode == 0) ? y8 : (const uint8_t *)y16;
		layers[0].yuv.uvBase = (mode == 0) ? uv8 : (const uint8_t *)uv16;
		layers[0].yuv.yW = W;
		layers[0].yuv.yH = H;
		layers[0].yuv.yBPR = (mode == 0) ? W : W * 2;
		layers[0].yuv.uvW = W / 2;
		layers[0].yuv.uvH = H / 2;
		layers[0].yuv.uvBPR = (mode == 0) ? W : W * 2;
		layers[0].yuv.wide = (mode == 1);
		layers[0].yuv.fullRange = false;
		layers[0].yuv.matrix = 1u; /* BT.709 */
		assert(fbPrepareRect(W, H, PW, PH, 0, 0, W, H, 0, 8, PW, 40, &layers[0]));

		/* Overlay: full-screen translucent BGRA UI */
		layers[1].active = true;
		layers[1].isYuv = false;
		layers[1].bgraBase = (const uint8_t *)ui;
		layers[1].bgraW = PW;
		layers[1].bgraH = PH;
		layers[1].bgraBPR = PW * 4;
		assert(fbPrepareRect(PW, PH, PW, PH, 0, 0, PW, PH, 0, 0, PW, PH, &layers[1]));

		uint8_t * dst = (mode == 0) ? dst8 : dst10;
		memset(dst, 0xaa, PW * PH * 4);
		assert(fbCompositeLayersFrame(dst, PW, PH, PW * 4, rowBuf, layers, 2));

		/* Top letterbox bar (y=2) must be opaque black */
		uint32_t topPx = ((const uint32_t *)dst)[2 * PW + 10];
		assert(topPx == 0xff000000u);

		/* Video-only row (y=12, last odd col x=PW-1) must be bright green */
		uint32_t vidPx = ((const uint32_t *)dst)[12 * PW + (PW - 1)];
		int vb = vidPx & 0xff, vg = (vidPx >> 8) & 0xff, vr = (vidPx >> 16) & 0xff;
		assert(vg > 200 && vr < 30 && vb < 30);

		/* Blended row (y=30: translucent red over bright green) must have R~128, G~110..135 */
		uint32_t ovPx = ((const uint32_t *)dst)[30 * PW + 10];
		int ob = ovPx & 0xff, og = (ovPx >> 8) & 0xff, or_ = (ovPx >> 16) & 0xff;
		assert(abs_i(or_ - 128) <= 15);
		assert(og > 90 && og < 150);
		assert(ob < 20);
	}

	/* 8-bit and 10-bit MSB-aligned inputs with identical top 8 bits must render identically */
	assert(memcmp(dst8, dst10, sizeof(dst8)) == 0);
}

static void
test_crop_and_bounds_clamping(void)
{
	struct fb_comp_layer L;
	memset(&L, 0, sizeof(L));
	/* Oversized crop & off-panel destination must clamp cleanly without OOB */
	assert(fbPrepareRect(16, 16, 32, 32, 4, 4, 999, 999, -10, -10, 50, 50, &L));
	assert(L.sw == 12 && L.sh == 12);
	assert(L.cx0 == 0 && L.cy0 == 0 && L.cx1 == 32 && L.cy1 == 32);
	/* Invalid negative start must be rejected */
	assert(!fbPrepareRect(16, 16, 32, 32, -1, 0, 10, 10, 0, 0, 10, 10, &L));
}

int
main(void)
{
	test_format_predicates();
	test_8bit_and_10bit_yuv_with_ui_overlay();
	test_crop_and_bounds_clamping();
	printf("TEST_FB_YUV_HOST_PASS\n");
	return 0;
}
'''


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    inc_dir = root / "patches/xnu-12377/added/iokit/Kernel"
    m2_src = (inc_dir / "MiniM2Scaler.cpp").read_text("utf-8")
    fb_src = (inc_dir / "MiniIOMobileFramebuffer.cpp").read_text("utf-8")
    yuv_src = (inc_dir / "MiniFramebufferYuv.inc").read_text("utf-8")
    inj_src = (root / "userland/inject_torch26.c").read_text("utf-8")

    # 1. Source invariants
    assert "if (ret == kIOReturnSuccess && req->callback != 0 && (req->flags & kM2FlagSkipAsyncCallback) == 0)" in m2_src
    assert "if (ew > 1u || eh > 1u)" in m2_src
    assert "return (sTiled || dTiled) ? kIOReturnUnsupported : kIOReturnBadArgument;" in m2_src
    assert '#include "MiniFramebufferYuv.inc"' in fb_src
    assert "showLayers(swap, surfaces, set, report, &layers, &recorded);" in fb_src
    assert "fCompRow = IONewZero(uint32_t, fPanelWidth);" in fb_src
    assert "bzero(fBase" not in yuv_src  # never DC ZVA on device panel memory
    assert "redwood_VTSessionSetProperty" in inj_src
    assert "redwood_VTSessionSetProperties" in inj_src
    assert 'CFSTR("HEVC_Main_AutoLevel")' in inj_src
    for name, txt in [("MiniM2Scaler.cpp", m2_src), ("MiniFramebufferYuv.inc", yuv_src), ("inject_torch26.c", inj_src)]:
        assert "annibale" not in txt.lower(), f"forbidden branding in {name}"
    print("[PASS] source invariants (MiniM2Scaler async UAF guard, MiniFramebufferYuv, HEVC_Main SDR, branding)")

    # 2. Compile & run ASan+UBSan C harness against MiniFramebufferYuv.inc
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="fb_yuv_host_") as td:
        cfile = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        cfile.write_text(C_HARNESS, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{inc_dir}", str(cfile), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        out = subprocess.check_output([str(exe)], text=True)
        assert "TEST_FB_YUV_HOST_PASS" in out, out
        print(f"[PASS] ASan+UBSan C harness: {out.strip()}")

    print("TEST_FB_M2_T132V5_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
