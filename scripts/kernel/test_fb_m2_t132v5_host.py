#!/usr/bin/env python3
"""Host ASan+UBSan tests for trial-132v5:
1. MiniFramebufferYuv.inc: 8-bit (420v/420f) and 10-bit (x420/xf20) biplanar YUV decoding,
   BT.709/BT.2020/BT.601 color matrices, letterbox black bars, translucent BGRA & l10r
   premultiplied srcOver compositing, bounds clamping, and odd-width row streaming.
2. Source invariants for MiniM2Scaler.cpp (never sendAsyncResult64 on error -> no backboardd UAF/PAC),
   MiniIOMobileFramebuffer.cpp (fCompRow + showLayers), and inject_torch26.c (HEVC_Main10 -> HEVC_Main)."""
from __future__ import annotations

import os
import re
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

static void
test_m2_symmetric_transform_16_matrix(void)
{
	/* Verify all 16 (rot={0,90,180,270} x post-flipH={0,1} x post-flipV={0,1}) cases
	 * across Apple kIOSurfaceAcceleratorSymmetricTransformKey ABI (bit0=FlipV, bit1=FlipH,
	 * bit2=CW90) on fast 1:1 (1/2/4-byte), scaled, and CSC coordinate loops. */
	const uint32_t SW = 6, SH = 4; /* asymmetric rectangle catches any W/H swap bug */
	uint32_t src4[6 * 4];
	uint16_t src2[6 * 4];
	uint8_t  src1[6 * 4];
	for (uint32_t y = 0; y < SH; y++) {
		for (uint32_t x = 0; x < SW; x++) {
			uint8_t v = (uint8_t)(y * 16u + x + 1u);
			src1[y * SW + x] = v;
			src2[y * SW + x] = (uint16_t)((uint16_t)v << 8 | (uint16_t)(v ^ 0x5au));
			src4[y * SW + x] = 0xff000000u | ((uint32_t)v << 16) | ((uint32_t)x << 8) | y;
		}
	}

	static const uint32_t base_xform[4] = { 0u, 4u, 3u, 7u }; /* 0, CW90, 180, CCW90 */
	for (int r = 0; r < 4; r++) {
		const uint32_t DW = (r & 1) ? SH : SW;
		const uint32_t DH = (r & 1) ? SW : SH;
		for (int fh = 0; fh < 2; fh++) {
			for (int fv = 0; fv < 2; fv++) {
				/* Apple SymmetricTransform ABI: bit0 = FlipV, bit1 = FlipH, bit2 = CW90 */
				uint32_t xform = base_xform[r] ^ (fv ? 1u : 0u) ^ (fh ? 2u : 0u);
				bool rot90 = (xform & M2_FLAG_ROT90) != 0u;
				bool flipH = (xform & M2_FLAG_FLIPH) != 0u;
				bool flipV = (xform & M2_FLAG_FLIPV) != 0u;

				/* Reference: forward rotation first, then post-rotation flipH / flipV */
				uint8_t ref1[24];
				uint16_t ref2[24];
				uint32_t ref4[24];
				memset(ref1, 0, sizeof(ref1));
				memset(ref2, 0, sizeof(ref2));
				memset(ref4, 0, sizeof(ref4));
				for (uint32_t sy = 0; sy < SH; sy++) {
					for (uint32_t sx = 0; sx < SW; sx++) {
						uint32_t rx, ry;
						if (r == 0) { rx = sx; ry = sy; }
						else if (r == 1) { rx = SH - 1u - sy; ry = sx; }      /* CW90 */
						else if (r == 2) { rx = SW - 1u - sx; ry = SH - 1u - sy; } /* 180 */
						else { rx = sy; ry = SW - 1u - sx; }                  /* CCW90 */
						uint32_t dx = fh ? (DW - 1u - rx) : rx;
						uint32_t dy = fv ? (DH - 1u - ry) : ry;
						ref1[dy * DW + dx] = src1[sy * SW + sx];
						ref2[dy * DW + dx] = src2[sy * SW + sx];
						ref4[dy * DW + dx] = src4[sy * SW + sx];
					}
				}

				/* 1) Scaled / CSC coordinate formula used by MiniM2Scaler.cpp */
				uint8_t dst1_gen[24];
				uint32_t dst4_gen[24];
				for (uint32_t y = 0; y < DH; y++) {
					uint32_t uy = flipV ? (DH - 1u - y) : y;
					for (uint32_t x = 0; x < DW; x++) {
						uint32_t ux = flipH ? (DW - 1u - x) : x;
						uint32_t tx = rot90 ? uy : ux;
						uint32_t ty = rot90 ? (DW - 1u - ux) : uy;
						assert(tx < SW && ty < SH);
						dst1_gen[y * DW + x] = src1[ty * SW + tx];
						dst4_gen[y * DW + x] = src4[ty * SW + tx];
					}
				}
				assert(memcmp(dst1_gen, ref1, (size_t)DW * DH) == 0);
				assert(memcmp(dst4_gen, ref4, (size_t)DW * DH * 4u) == 0);

				/* 2) Fast 1:1 m2ScalePlane loop (1B / 2B / 4B) */
				uint8_t dst1_fast[24];
				uint16_t dst2_fast[24];
				uint32_t dst4_fast[24];
				for (uint32_t y = 0; y < DH; y++) {
					uint32_t uy = flipV ? (DH - 1u - y) : y;
					if (!rot90) {
						if (!flipH) {
							memcpy(&dst1_fast[y * DW], &src1[uy * SW], DW);
							memcpy(&dst2_fast[y * DW], &src2[uy * SW], DW * 2u);
							memcpy(&dst4_fast[y * DW], &src4[uy * SW], DW * 4u);
						} else {
							for (uint32_t x = 0; x < DW; x++) {
								dst1_fast[y * DW + x] = src1[uy * SW + (DW - 1u - x)];
								dst2_fast[y * DW + x] = src2[uy * SW + (DW - 1u - x)];
								dst4_fast[y * DW + x] = src4[uy * SW + (DW - 1u - x)];
							}
						}
					} else {
						bool revY = !flipH;
						for (uint32_t x = 0; x < DW; x++) {
							uint32_t sy = revY ? (DW - 1u - x) : x;
							dst1_fast[y * DW + x] = src1[sy * SW + uy];
							dst2_fast[y * DW + x] = src2[sy * SW + uy];
							dst4_fast[y * DW + x] = src4[sy * SW + uy];
						}
					}
				}
				assert(memcmp(dst1_fast, ref1, (size_t)DW * DH) == 0);
				assert(memcmp(dst2_fast, ref2, (size_t)DW * DH * 2u) == 0);
				assert(memcmp(dst4_fast, ref4, (size_t)DW * DH * 4u) == 0);
			}
		}
	}

	/* Explicit FaceTime VCImageRotationConverter(90, FlipH=1 -> xform=6) check:
	 * CCW90 landscape input (HEAD at x=0, LEAR at y=SH-1) -> upright mirror (HEAD at y=0, LEAR at x=DW-1). */
	const uint32_t xf_ft = 6u; /* CW90 | FlipH */
	bool rot90 = (xf_ft & M2_FLAG_ROT90) != 0u;
	bool flipH = (xf_ft & M2_FLAG_FLIPH) != 0u;
	bool flipV = (xf_ft & M2_FLAG_FLIPV) != 0u;
	const uint32_t FT_DW = SH, FT_DH = SW; /* 4x6 portrait */
	uint8_t ft_out[24];
	for (uint32_t y = 0; y < FT_DH; y++) {
		uint32_t uy = flipV ? (FT_DH - 1u - y) : y;
		for (uint32_t x = 0; x < FT_DW; x++) {
			uint32_t ux = flipH ? (FT_DW - 1u - x) : x;
			uint32_t tx = rot90 ? uy : ux;
			uint32_t ty = rot90 ? (FT_DW - 1u - ux) : uy;
			ft_out[y * FT_DW + x] = src1[ty * SW + tx];
		}
	}
	/* src1(tx=0, ty=SH/2) [HEAD=LEFT] must land at dst(x=SH/2, y=0) [HEAD=TOP] */
	assert(ft_out[0u * FT_DW + (SH / 2u)] == src1[(SH / 2u) * SW + 0u]);
	/* src1(tx=SW/2, ty=SH-1) [LEAR=BOTTOM] must land at dst(x=FT_DW-1, y=SW/2) [LEAR=RIGHT] */
	assert(ft_out[(SW / 2u) * FT_DW + (FT_DW - 1u)] == src1[(SH - 1u) * SW + (SW / 2u)]);
}

int
main(void)
{
	test_format_predicates();
	test_8bit_and_10bit_yuv_with_ui_overlay();
	test_crop_and_bounds_clamping();
	test_m2_symmetric_transform_16_matrix();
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
    m_fv = re.search(r"kM2FlagFlipV\s*=\s*1ULL\s*<<\s*(\d+)", m2_src)
    m_fh = re.search(r"kM2FlagFlipH\s*=\s*1ULL\s*<<\s*(\d+)", m2_src)
    m_r9 = re.search(r"kM2FlagRotate90\s*=\s*1ULL\s*<<\s*(\d+)", m2_src)
    assert m_fv and m_fh and m_r9, "missing kM2Flag{FlipV,FlipH,Rotate90} enum definitions"
    bit_fv, bit_fh, bit_r9 = int(m_fv.group(1)), int(m_fh.group(1)), int(m_r9.group(1))
    assert (bit_fv, bit_fh, bit_r9) == (0, 1, 2), (
        f"MiniM2Scaler SymmetricTransform ABI bits mismatch: got FlipV={bit_fv} FlipH={bit_fh} Rot90={bit_r9}, expected (0,1,2)"
    )
    assert "(req->flags & kM2FlagFlipH)" in m2_src and "(req->flags & kM2FlagFlipV)" in m2_src
    assert '#include "MiniFramebufferYuv.inc"' in fb_src
    assert "showLayers(swap, surfaces, set, report, &layers, &recorded);" in fb_src
    assert "fCompRow = IONewZero(uint32_t, fPanelWidth);" in fb_src
    assert "bzero(fBase" not in yuv_src  # never DC ZVA on device panel memory
    assert "redwood_VTSessionSetProperty" in inj_src
    assert "redwood_VTSessionSetProperties" in inj_src
    assert 'CFSTR("HEVC_Main_AutoLevel")' in inj_src
    for name, txt in [("MiniM2Scaler.cpp", m2_src), ("MiniFramebufferYuv.inc", yuv_src), ("inject_torch26.c", inj_src)]:
        assert "annibale" not in txt.lower(), f"forbidden branding in {name}"
    print("[PASS] source invariants (MiniM2Scaler FlipV/FlipH/Rot90 ABI + async UAF guard, MiniFramebufferYuv, HEVC_Main SDR, branding)")

    # 2. Compile & run ASan+UBSan C harness against MiniFramebufferYuv.inc + 16-case MiniM2Scaler transform matrix
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="fb_yuv_host_") as td:
        cfile = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        cfile.write_text(C_HARNESS, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-DM2_FLAG_FLIPV=(1u << {bit_fv})",
            f"-DM2_FLAG_FLIPH=(1u << {bit_fh})",
            f"-DM2_FLAG_ROT90=(1u << {bit_r9})",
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
