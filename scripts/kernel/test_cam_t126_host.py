#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Step 38 (trial-126):
  - ABI _Static_assert checks (redwood_camera.h)
  - Generated nx789j_cam_tables.h invariants
  - DW9784 soft-landing walk <= 32 codes/step & park invariants
  - Per-sensor exposure clamping + OV50D40 <<1 VTS/exp encoding
  - Direct compilation & execution of userland/camera_isp.c (AE/AWB/sharpness/NV12/BGRA/still)
    across all 3 NX789J sensors (OV50E40 1920x1080, OV16A1Q 2304x1728, OV50D40 3840x2160).
"""
import os
import pathlib
import subprocess
import sys
import tempfile

C_TEST = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_camera.h"
#include "nx789j_cam_tables.h"
#include "camera_isp.h"

/* Mirror kernel DW9784 soft-landing step logic */
static unsigned
simulate_vcm_walk(uint32_t start, uint32_t target, uint32_t *final_out)
{
	if (target > NX_DW9784_MAX_CODE) {
		target = NX_DW9784_MAX_CODE;
	}
	uint32_t cur = start;
	unsigned steps = 0;
	while (cur != target) {
		uint32_t prev = cur;
		if (target > cur) {
			uint32_t d = target - cur;
			cur += d > NX_DW9784_SOFT_STEP ? NX_DW9784_SOFT_STEP : d;
		} else {
			uint32_t d = cur - target;
			cur -= d > NX_DW9784_SOFT_STEP ? NX_DW9784_SOFT_STEP : d;
		}
		uint32_t jump = cur > prev ? cur - prev : prev - cur;
		assert(jump >= 1u && jump <= NX_DW9784_SOFT_STEP);
		assert(cur <= NX_DW9784_MAX_CODE);
		steps++;
	}
	*final_out = cur;
	return steps;
}

/* Mirror kernel exposure clamping for sensors 1, 2, 3 */
struct sensor_lim {
	uint32_t sensor, fll_min, fll_max, margin, gain_unity, gain_max;
};
static void
clamp_exp(const struct sensor_lim *sp, uint32_t lines, uint32_t gain, uint32_t frame_lines,
    uint32_t *vts_o, uint32_t *exp_o, uint32_t *gain_o)
{
	uint32_t exp = lines, vts = frame_lines, g = gain;
	if (exp < 8u) exp = 8u;
	if (exp > sp->fll_max - sp->margin) exp = sp->fll_max - sp->margin;
	if (vts == 0u) vts = exp + sp->margin;
	if (vts < sp->fll_min) vts = sp->fll_min;
	if (vts > sp->fll_max) vts = sp->fll_max;
	vts &= ~1u;
	if (exp > vts - sp->margin) exp = vts - sp->margin;
	if (sp->sensor == 2u) {
		exp &= ~1u;
		if (exp < 8u) exp = 8u;
	}
	if (g < sp->gain_unity) g = sp->gain_unity;
	if (g > sp->gain_max) g = sp->gain_max;
	if (sp->sensor != 2u) g &= ~1u;
	*vts_o = vts;
	*exp_o = exp;
	*gain_o = g;
}

static void
pack_raw10_row(uint8_t *dst, const uint16_t *px, uint32_t w)
{
	for (uint32_t x = 0; x < w; x += 4) {
		uint8_t *g = dst + (x >> 2) * 5;
		uint8_t lsb = 0;
		for (int i = 0; i < 4; i++) {
			uint16_t v = px[x + i] & 0x3ffu;
			g[i] = (uint8_t)(v >> 2);
			lsb |= (uint8_t)((v & 3u) << (i * 2));
		}
		g[4] = lsb;
	}
}

static uint8_t *
make_synthetic_raw10(uint32_t w, uint32_t h, uint32_t stride, bool sharp_checker)
{
	uint8_t *buf = calloc((size_t)stride * h, 1);
	uint16_t *row = malloc(sizeof(uint16_t) * w);
	assert(buf && row);
	for (uint32_t y = 0; y < h; y++) {
		for (uint32_t x = 0; x < w; x++) {
			if (sharp_checker) {
				bool hi = (((x / 16) ^ (y / 16)) & 1) != 0;
				row[x] = hi ? 640u : 140u;
			} else {
				/* Smooth ramp (low high-frequency energy) */
				row[x] = (uint16_t)(300u + (x * 80u) / w + (y * 60u) / h);
			}
		}
		pack_raw10_row(buf + (size_t)y * stride, row, w);
	}
	free(row);
	return buf;
}

int
main(void)
{
	/* 1. ABI & table invariants */
	assert(sizeof(struct redwood_camera_frame) == 120u);
	assert(sizeof(struct redwood_camera_command) == 24u);
	assert(sizeof(struct redwood_camera_info) == 44u);
	assert(sizeof(struct redwood_camera_capture) == 88u);
	assert((REDWOOD_CAM_INFO_FLAG_ULTRA_DETECTED) == (1u << 9));
	assert((REDWOOD_CAM_INFO_FLAG_AF_VCM) == (1u << 10));

	assert(sizeof(nx_ov50e40_mode7) / sizeof(nx_ov50e40_mode7[0]) == 352u);
	assert(sizeof(nx_ov16a1q_mode1) / sizeof(nx_ov16a1q_mode1[0]) == 650u);
	assert(sizeof(nx_ov50d40_init) / sizeof(nx_ov50d40_init[0]) == 1649u);
	assert(sizeof(nx_ov50d40_mode1) / sizeof(nx_ov50d40_mode1[0]) == 116u);
	assert(nx_ov16a1q_mode1[0].reg == 0x0103u && nx_ov16a1q_mode1[0].val == 0x01u);
	assert(nx_ov50d40_init[0].reg == 0x0103u && nx_ov50d40_init[0].val == 0x01u);
	assert(NX_DW9784_ADDR7 == 0x72u && NX_DW9784_INIT_CODE == 400u && NX_DW9784_SOFT_STEP == 32u);

	/* 2. DW9784 soft-landing walk tests */
	uint32_t pos = 0;
	unsigned s1 = simulate_vcm_walk(400u, 16u, &pos);
	assert(pos == 16u && s1 == 12u);
	unsigned s2 = simulate_vcm_walk(16u, 900u, &pos);
	assert(pos == 900u && s2 == 28u);
	unsigned s3 = simulate_vcm_walk(900u, 400u, &pos);
	assert(pos == 400u && s3 == 16u);
	unsigned s4 = simulate_vcm_walk(400u, 5000u, &pos);
	assert(pos == 1023u && s4 == 20u);
	unsigned s5 = simulate_vcm_walk(1023u, 0u, &pos);
	assert(pos == 0u && s5 == 32u);

	/* 3. Per-sensor exposure clamping & OV50D40 << 1 encoding */
	struct sensor_lim lims[3] = {
		{ 1u, 10544u, 65534u, 16u, 256u, 16320u },
		{ 2u, 3920u,  32766u,  8u, 256u,  3968u },
		{ 3u, 5128u,  65534u, 16u, 256u,  3968u },
	};
	uint32_t vts, exp, gain;
	clamp_exp(&lims[0], 0u, 10u, 0u, &vts, &exp, &gain);
	assert(vts == 10544u && exp == 8u && gain == 256u);
	clamp_exp(&lims[0], 99999u, 99999u, 99999u, &vts, &exp, &gain);
	assert(vts == 65534u && exp == 65518u && gain == 16320u);

	clamp_exp(&lims[1], 1959u, 513u, 0u, &vts, &exp, &gain);
	assert(vts == 3920u && (exp & 1u) == 0u && exp == 1958u && gain == 513u);

	clamp_exp(&lims[2], 65530u, 4095u, 65535u, &vts, &exp, &gain);
	assert(vts == 65534u && exp == 65518u && gain == 3968u);
	uint32_t vts2 = vts << 1, exp2 = exp << 1;
	assert(vts2 <= 0xffffffu && exp2 <= 0xffffffu && vts2 == 131068u && exp2 == 131036u);

	/* 4. Real camera_isp.c test across all 3 sensor formats + sharpness + zoom + NV12/BGRA/still */
	struct { uint32_t sensor, w, h, stride, bayer, line_ns, fll_min, fll_max, margin, gain_max; } cfgs[3] = {
		{ 1u, 1920u, 1080u, 2400u, 0u, 3161u, 10544u, 65534u, 16u, 16320u },
		{ 2u, 2304u, 1728u, 2880u, 3u, 8503u,  3920u, 32766u,  8u,  3968u },
		{ 3u, 3840u, 2160u, 4800u, 0u, 6498u,  5128u, 65534u, 16u,  3968u },
	};
	for (int i = 0; i < 3; i++) {
		uint8_t *raw_sharp = make_synthetic_raw10(cfgs[i].w, cfgs[i].h, cfgs[i].stride, true);
		uint8_t *raw_blur = make_synthetic_raw10(cfgs[i].w, cfgs[i].h, cfgs[i].stride, false);
		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		memcpy(f.magic, REDWOOD_CAMERA_MAGIC, 8);
		f.header_bytes = sizeof(f);
		f.width = cfgs[i].w;
		f.height = cfgs[i].h;
		f.stride = cfgs[i].stride;
		f.format = 1u;
		f.bayer = cfgs[i].bayer;
		f.black = 64u;
		f.sequence = 1u;
		f.exposure_lines = cfgs[i].fll_min / 2u;
		f.line_ns = cfgs[i].line_ns;
		f.gain = 512u;
		f.gain_unity = 256u;
		f.gain_max = cfgs[i].gain_max;
		f.frame_lines = cfgs[i].fll_min;
		f.frame_lines_min = cfgs[i].fll_min;
		f.frame_lines_max = cfgs[i].fll_max;
		f.margin = cfgs[i].margin;
		f.sensor = cfgs[i].sensor;
		f.focus = (cfgs[i].sensor == 1u) ? 400u : REDWOOD_CAMERA_NO_FOCUS;

		float lv_s = 0, lv_b = 0;
		float sh_s = isp_sharpness(&f, raw_sharp, 0.3f, 0.3f, 0.7f, 0.7f, &lv_s);
		float sh_b = isp_sharpness(&f, raw_blur, 0.3f, 0.3f, 0.7f, 0.7f, &lv_b);
		assert(sh_s > sh_b * 5.0f && lv_s > 100.0f);

		struct isp isp;
		struct isp_stats st;
		struct redwood_camera_command cmd;
		isp_init(&isp);
		isp_measure(&isp, &f, raw_sharp, &st);
		assert(st.cells > 0 && st.mean[1] > 100.0);
		isp_awb(&isp, &st);
		(void)isp_ae(&isp, &f, &st, &cmd);

		/* Render preview NV12 at 1280x720 with zoom=1.0 AND zoom=2.5 (exercises vert+affine path!) */
		uint32_t pw = 1280u, ph = 720u;
		uint8_t *ybuf = calloc((size_t)pw * ph, 1);
		uint8_t *uvbuf = calloc((size_t)pw * (ph / 2u), 1);
		uint8_t *bgra = calloc((size_t)pw * ph * 4u, 1);
		assert(ybuf && uvbuf && bgra);

		isp.zoom = 1.0f;
		isp_render_nv12(&isp, &f, raw_sharp, ybuf, pw, uvbuf, pw, pw, ph, 0u, ph, false);
		assert(ybuf[pw * (ph / 2u) + pw / 2u] > 10u);

		isp.zoom = 2.5f;
		isp.turned = (i == 1);
		isp_render_nv12(&isp, &f, raw_sharp, ybuf, pw, uvbuf, pw, pw, ph, 0u, ph, true);
		isp_render_bgra(&isp, &f, raw_sharp, bgra, pw * 4u, pw, ph, 0u, ph);
		assert(bgra[3] == 255u);

		/* Still render at small crop for fast ASan check */
		isp.zoom = 1.0f;
		isp.turned = false;
		isp_render_still_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 360u, 0u, 360u, false);

		free(ybuf);
		free(uvbuf);
		free(bgra);
		free(raw_sharp);
		free(raw_blur);
		isp_destroy(&isp);
		printf("  sensor=%u (%ux%u bayer=%u): sharpness=%.4f vs blur=%.4f PASS\n",
		    cfgs[i].sensor, cfgs[i].w, cfgs[i].h, cfgs[i].bayer, sh_s, sh_b);
	}
	printf("TEST_CAM_T126_HOST_ALL_PASS\n");
	return 0;
}
'''


def main():
    repo = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("/tmp/t126_repo")
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    dev_inc = repo / "patches/xnu-12377/added/bsd/dev"
    userland = repo / "userland"

    with tempfile.TemporaryDirectory(prefix="cam_t126_test_") as td:
        tdp = pathlib.Path(td)
        # Linux host shim for Darwin <sys/ioccom.h>
        (tdp / "sys").mkdir()
        (tdp / "sys/ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
        src = tdp / "test_cam.c"
        exe = tdp / "test_cam"
        src.write_text(C_TEST, encoding="utf-8")
        cc = os.environ.get("HOST_CC", "/usr/bin/clang")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdp}", f"-I{sys_inc}", f"-I{dev_inc}", f"-I{userland}",
            str(src), str(userland / "camera_isp.c"),
            "-lm", "-o", str(exe),
        ]
        print("$", " ".join(cmd))
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
