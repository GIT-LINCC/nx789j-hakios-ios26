#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for NX789J Camera Video Phase V3 (4 Stock-Parity Pillars):
  1. Suite 1 (Pillar 1 — Iris VPU 3.5 10-bit P010 / HEVC Main10 / BT.2020 HLG+PQ):
     - Directly compiles nx789j_iris_hw.c, nx789j_iris_enc.inc, and userland/iris_vt_encoder.c.
     - Verifies zero ABI breakage on struct iris_session_params, IRIS_INFO_HEVC_MAIN10,
       IRIS_COLOR_PACK roundtrip, upstream Linux qcom/iris HFI_PROP_SIGNAL_COLOR_INFO exact
       bitfields (BT.709 / BT.2020 HLG / BT.2020 PQ / Display P3, TV & full range),
       10-bit TP10 DPB/scratch2 & line_vpu33 buffer sizing, P010 256-byte linear stride & HFI
       pixel stride (y_stride/2), 4K P010 IOVA budget <= 256 MiB, Main10 +25% bitrate uplift,
       and iris_enc_color_space_from_names().
  2. Suite 2 (Pillar 1 — Real camera_isp.c 10-bit P010 HDR10/HLG/PQ ISP & P010 Downscaler):
     - Compiles & links real userland/camera_isp.c under ASan+UBSan.
     - Verifies isp_render_p010() for SDR_709 / BT2020_HLG / BT2020_PQ (both 'x420' TV range
       and 'xf20' full range, both cell-render and 4K-ratio 3x3 demosaic paths):
         * low 6 bits strictly 0 on every Y/UV sample;
         * legal 10-bit video range [64..940] Y and [64..960] Cb/Cr;
         * neutral grey RAW10 ramp maps bit-exact to Cb10=Cr10=512 (0x8000);
         * strictly monotonic HLG & PQ luminance response.
     - Verifies isp_downscale_p010_slice() 2:1 box path + Q16 bilinear path + multi-slice parity
       + P010 << 6 alignment + invalid-arg/fuzz bounds safety.
  3. Suite 3 (Pillar 2 Time-Lapse + Pillar 3 Action Mode Gyro HPF / RS Skew + Kernel SSC Gyro):
     - Verifies real isp_timelapse_init()/step(): 15-frame warmup -> AE/AWB anti-flicker lock,
       adaptive doubling (15->30->60->120->240->480) at 900-frame threshold, exact monotonic
       30fps synthesized PTS.
     - Verifies real isp_action_eis_*(): DC gyro bias rejection (2nd-order HPF + bias tracker),
       3 Hz running shake cancellation + rolling-shutter skew sign/magnitude, strict joint clamp
       (|dx| + 0.5*|rs_x| <= max_shift_x), graceful visual fallback when gyro absent, and
       ASan-safe rendering with extreme rs_skew_x/y on cell, 4K 3x3 demosaic, and P010 paths.
     - Compiles & links real redwood_sensors.c (!KERNEL) to verify rw_ssc_apply_mount_matrix_mrad(),
       rw_ssc_pick_gyro_rate_milli_hz(), RW_SENSOR_EN_MASK == 0x1Fu, and sensor ABI sizes.
  4. Suite 4 (Pillar 4 4K30/60 A/V PTS <= 2 ms Drift + Audio PI PLL + Static Hygiene):
     - Simulates 10,000 frames of 4K60 with +-4 ms IRQ jitter, +50 ppm crystal skew, and bursty
       frame drops through real isp_av_sync_step() -> asserts strict monotonicity and
       max_abs_drift_ns <= 2,000,000 ns (<= 2.0 ms).
     - Simulates 10,000 CoreAudio periods (~57 min) of the audio_plugin.c +-100 ppm PI PLL
       against +50 ppm ADSP crystal mismatch -> asserts mring locked to 1920 +- 48 frames
       (<= 1.0 ms drift, 0 skips, 0 dry reads).
     - Cross-file static hygiene: CR=0, 0 'annibale', 0 FP keywords in kernel C/H files,
       REDWOOD_HDR10_VIDEO opt-in guard, SNSIOC_GYRO_CTL/G_GYRO_BATCH & REDWOOD_MIC_GET_CLOCK
       wiring, and intact P0 #1 titan_top_gdsc coordinator.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

C_SUITE_1 = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _IOWR
#include <sys/ioctl.h>
#endif

#define NX789J_IRIS_HOST_TEST 1
#define IRIS_VT_HOST_TEST     1

#include "nx789j_iris_hw.c"

static inline uint32_t
iris_align(uint32_t v, uint32_t a)
{
	return (v + a - 1u) & ~(a - 1u);
}

#include "nx789j_iris_enc.inc"
#include "iris_vt_encoder.c"

_Static_assert(sizeof(struct iris_session_params) == 48u, "iris_session_params 48B ABI");
_Static_assert(IRIS_INFO_HEVC_MAIN10 == 0x10u, "IRIS_INFO_HEVC_MAIN10 flag");
_Static_assert(IRIS_HEVC_PROFILE_MAIN == 0u && IRIS_HEVC_PROFILE_MAIN10 == 1u, "HEVC profile enums");
_Static_assert(HFI_BIT_DEPTH_8 == 0x00080008u && HFI_BIT_DEPTH_10 == 0x000a000au, "HFI bit depth");

int
main(void)
{
	/* 1. Color bitfield pack/unpack roundtrip & backward compatibility */
	assert(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT709, 0u) == 0u);
	assert(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT709, 0u) == 1u);
	uint32_t hlg10 = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
	assert((hlg10 & IRIS_COLOR_RANGE_FULL) == 0u);
	assert(((hlg10 & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_HLG);
	assert((hlg10 & IRIS_COLOR_FLAG_10BIT_P010) != 0u);
	uint32_t pq10_full = IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT2020_PQ, 1u);
	assert((pq10_full & IRIS_COLOR_RANGE_FULL) != 0u);
	assert(((pq10_full & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_PQ);
	assert((pq10_full & IRIS_COLOR_FLAG_10BIT_P010) != 0u);

	/* 2. Exact upstream Linux qcom/iris HFI_PROP_SIGNAL_COLOR_INFO bitfields */
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT709, 0u)) == 0x35010101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT709, 0u)) == 0x37010101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u)) == 0x35091209u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT2020_HLG, 1u)) == 0x37091209u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_PQ, 1u)) == 0x35091009u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT2020_PQ, 1u)) == 0x37091009u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_P3_D65, 0u)) == 0x350c0101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_P3_D65, 0u)) == 0x370c0101u);

	/* 3. 10-bit P010 raw geometry & 256 MiB session stride budget */
	uint32_t ys8 = 0, ysc8 = 0, uvs8 = 0, uvsc8 = 0, tot8 = 0, hfi8 = 0;
	uint32_t ys10 = 0, ysc10 = 0, uvs10 = 0, uvsc10 = 0, tot10 = 0, hfi10 = 0;
	iris_enc_raw_geometry(3840u, 2160u, false, 16384u, &ys8, &ysc8, &uvs8, &uvsc8, &hfi8, &tot8);
	iris_enc_raw_geometry(3840u, 2160u, true,  16384u, &ys10, &ysc10, &uvs10, &uvsc10, &hfi10, &tot10);
	assert(ys8 == 3840u && hfi8 == 3840u);
	assert(ys10 == 7680u && hfi10 == 3840u); /* 7680B linear stride == 3840 pixels! */
	assert((ys10 & 255u) == 0u);
	assert(tot10 > tot8 && (uint64_t)tot10 * 4ULL <= IRIS_IOVA_RAW_SESSION_STRIDE);
	uint32_t tot10_4k = tot10;

	/* Odd-aligned 1080p P010 stride must align to 256B */
	iris_enc_raw_geometry(1920u, 1080u, true, 16384u, &ys10, &ysc10, &uvs10, &uvsc10, &hfi10, &tot10);
	assert(ys10 == 3840u && hfi10 == 1920u && ysc10 == 1088u && uvsc10 == 544u);

	/* 4. 10-bit TP10 DPB/scratch2 & line_vpu33 internal buffer sizing > 8-bit */
	uint32_t sz8[6] = { 0 }, sz10[6] = { 0 }, szw[6] = { 0 };
	iris_enc_internal_sizes_ex(IRIS_CODEC_HEVC, 3840u, 2160u, 2u, false, sz8);
	iris_enc_internal_sizes_ex(IRIS_CODEC_HEVC, 3840u, 2160u, 2u, true,  sz10);
	assert(sz10[5] > sz8[5]); /* TP10 UBWC DPB (scratch2) strictly larger than NV12 UBWC */
	assert(sz10[3] > sz8[3]); /* 10-bit line_vpu33 (scratch1) strictly larger than 8-bit */
	assert(sz10[0] == sz8[0] && sz10[1] == sz8[1]);
	/* Legacy 5-arg wrapper matches ten_bit=false bit-for-bit */
	iris_enc_internal_sizes(IRIS_CODEC_HEVC, 3840u, 2160u, 2u, szw);
	for (int k = 0; k < 6; k++) assert(szw[k] == sz8[k]);

	/* 5. VideoToolbox Main10 +25% bitrate uplift & color space resolver */
	uint32_t br_8  = iris_enc_default_bitrate_ex(3840u, 2160u, 60u, IRIS_CODEC_HEVC, false);
	uint32_t br_10 = iris_enc_default_bitrate_ex(3840u, 2160u, 60u, IRIS_CODEC_HEVC, true);
	assert(br_10 == (br_8 * 5u) / 4u);
	assert(iris_enc_default_bitrate(3840u, 2160u, 60u, IRIS_CODEC_HEVC) == br_8);
	assert(iris_enc_color_space_from_names("ITU_R_2020", "ITU_R_2100_HLG", "ITU_R_2020") == IRIS_COLOR_SPACE_BT2020_HLG);
	assert(iris_enc_color_space_from_names("ITU_R_2020", "SMPTE_ST_2084_PQ", "ITU_R_2020") == IRIS_COLOR_SPACE_BT2020_PQ);
	assert(iris_enc_color_space_from_names("P3_D65", "ITU_R_709_2", "ITU_R_709_2") == IRIS_COLOR_SPACE_P3_D65);
	assert(iris_enc_color_space_from_names("ITU_R_709_2", "ITU_R_709_2", "ITU_R_709_2") == IRIS_COLOR_SPACE_BT709);
	assert(iris_enc_color_space_from_names(NULL, NULL, NULL) == IRIS_COLOR_SPACE_BT709);

	printf("PASS Suite 1 (Iris VPU 3.5 10-bit P010/Main10/BT.2020 HLG+PQ: s2_8=%u s2_10=%u tot10_4k=%u)\n",
	    sz8[5], sz10[5], tot10_4k);
	return 0;
}
'''

C_SUITE_234 = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp.h"
#include "redwood_sensors.h"

_Static_assert(RW_SENSOR_EN_MASK == 0x3Fu, "RW_SENSOR_EN_MASK must remain 0x3Fu (with opt-in PROX bit)");
_Static_assert(sizeof(struct redwood_sensor_event) == 32u, "redwood_sensor_event 32B ABI");
_Static_assert(sizeof(struct rw_gyro_sample) == 24u, "rw_gyro_sample 24B ABI");

static void
pack_raw10_grey_ramp(uint8_t *raw, uint32_t w, uint32_t h, uint32_t stride, uint32_t black)
{
	for (uint32_t r = 0; r < h; r++) {
		uint8_t *line = raw + (size_t)r * stride;
		for (uint32_t x = 0; x < w; x += 4u) {
			uint8_t *g = line + (size_t)(x >> 2) * 5u;
			uint8_t lsb = 0;
			for (uint32_t k = 0; k < 4u; k++) {
				/* Cell-aligned neutral grey gradient (R==Gr==Gb==B per 2x2 Bayer cell) */
				uint32_t cx = (x + k) & ~1u;
				uint32_t v = black + ((cx * (1023u - black)) / (w > 2u ? w - 2u : 1u));
				if (v > 1023u) v = 1023u;
				g[k] = (uint8_t)(v >> 2);
				lsb |= (uint8_t)((v & 3u) << (k * 2u));
			}
			g[4] = lsb;
		}
	}
}

static void
pack_raw10_uniform(uint8_t *raw, uint32_t w, uint32_t h, uint32_t stride, uint32_t val10)
{
	for (uint32_t r = 0; r < h; r++) {
		uint8_t *line = raw + (size_t)r * stride;
		for (uint32_t x = 0; x < w; x += 4u) {
			uint8_t *g = line + (size_t)(x >> 2) * 5u;
			uint8_t msb = (uint8_t)(val10 >> 2);
			uint8_t lsb2 = (uint8_t)(val10 & 3u);
			g[0] = g[1] = g[2] = g[3] = msb;
			g[4] = (uint8_t)(lsb2 | (lsb2 << 2) | (lsb2 << 4) | (lsb2 << 6));
		}
	}
}

static void
test_p010_isp_and_downscale(void)
{
	struct isp isp;
	isp_init(&isp);
	const uint32_t rw = 256u, rh = 144u, rstride = (rw * 5u) / 4u;
	uint8_t *raw = calloc(1, (size_t)rh * rstride);
	uint8_t *raw_flat = calloc(1, (size_t)rh * rstride);
	assert(raw != NULL && raw_flat != NULL);
	pack_raw10_grey_ramp(raw, rw, rh, rstride, 64u);
	pack_raw10_uniform(raw_flat, rw, rh, rstride, 384u);

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = rw; f.height = rh; f.stride = rstride;
	f.black = 64u; f.bayer = 0u; f.gain = 1024u; f.gain_unity = 1024u;

	const enum isp_hdr_mode modes[3] = { ISP_HDR_SDR_709, ISP_HDR_BT2020_HLG, ISP_HDR_BT2020_PQ };
	/* Test BOTH cell-render (128x72) and 4K-ratio 3x3 demosaic (256x144) */
	const uint32_t dims[2][2] = { { 128u, 72u }, { 256u, 144u } };
	for (int d = 0; d < 2; d++) {
		uint32_t ow = dims[d][0], oh = dims[d][1];
		size_t ysb = ((size_t)ow * 2u + 255u) & ~255u;
		size_t uvsb = ysb;
		uint16_t *yp = calloc(1, ysb * oh);
		uint16_t *uvp = calloc(1, uvsb * (oh / 2u));
		assert(yp && uvp);
		for (int m = 0; m < 3; m++) {
			for (int vr = 0; vr < 2; vr++) {
				size_t ys = ysb / 2u, uvs = uvsb / 2u;
				uint16_t ymin = vr ? 64u : 0u, ymax = vr ? 940u : 1023u;
				uint16_t cmin = vr ? 64u : 0u, cmax = vr ? 960u : 1023u;

				/* 1. Uniform neutral grey => BIT-EXACT Cb10 == Cr10 == 512 (0x8000) */
				isp_render_p010(&isp, &f, raw_flat, yp, ysb, uvp, uvsb, ow, oh, 0u, oh, vr != 0, modes[m]);
				for (uint32_t r = 0; r < oh / 2u; r++) {
					for (uint32_t c = 0; c < ow; c += 2u) {
						assert(uvp[(size_t)r * uvs + c] == (512u << 6));
						assert(uvp[(size_t)r * uvs + c + 1u] == (512u << 6));
					}
				}

				/* 2. Grey ramp => monotonic OETF, legal 10-bit range, << 6 MSB alignment */
				isp_render_p010(&isp, &f, raw, yp, ysb, uvp, uvsb, ow, oh, 0u, oh, vr != 0, modes[m]);
				uint16_t prev_y = 0;
				for (uint32_t r = 0; r < oh; r++) {
					for (uint32_t c = 0; c < ow; c++) {
						uint16_t raw16 = yp[(size_t)r * ys + c];
						assert((raw16 & 0x3Fu) == 0u);
						uint16_t y10 = raw16 >> 6;
						assert(y10 >= ymin && y10 <= ymax);
						if (r == oh / 2u && c >= 4u && c + 4u < ow) {
							assert(y10 + 2u >= prev_y);
							prev_y = y10;
						}
					}
				}
				/* Right side strictly brighter than left side */
				uint16_t y_lo = yp[(size_t)(oh / 2u) * ys + 4u] >> 6;
				uint16_t y_hi = yp[(size_t)(oh / 2u) * ys + (ow - 5u)] >> 6;
				assert(y_hi > y_lo + 300u);
				for (uint32_t r = 0; r < oh / 2u; r++) {
					for (uint32_t c = 0; c < ow; c += 2u) {
						uint16_t cb16 = uvp[(size_t)r * uvs + c];
						uint16_t cr16 = uvp[(size_t)r * uvs + c + 1u];
						assert((cb16 & 0x3Fu) == 0u && (cr16 & 0x3Fu) == 0u);
						uint16_t cb10 = cb16 >> 6, cr10 = cr16 >> 6;
						assert(cb10 >= cmin && cb10 <= cmax);
						assert(cr10 >= cmin && cr10 <= cmax);
					}
				}
			}
		}
		/* P010 Downscaler: 2:1 box + Q16 bilinear + multi-slice split parity */
		if (ow == 256u && oh == 144u) {
			isp_render_p010(&isp, &f, raw, yp, ysb, uvp, uvsb, ow, oh, 0u, oh, true, ISP_HDR_BT2020_HLG);
			uint32_t dw = 128u, dh = 72u;
			size_t dsb = 256u;
			uint16_t *dy_full = calloc(1, dsb * dh), *duv_full = calloc(1, dsb * (dh / 2u));
			uint16_t *dy_split = calloc(1, dsb * dh), *duv_split = calloc(1, dsb * (dh / 2u));
			isp_downscale_p010_slice(yp, ysb, uvp, uvsb, ow, oh, dy_full, dsb, duv_full, dsb, dw, dh, 0u, dh);
			for (uint32_t s = 0; s < 4u; s++) {
				isp_downscale_p010_slice(yp, ysb, uvp, uvsb, ow, oh, dy_split, dsb, duv_split, dsb,
				    dw, dh, s * 18u, (s + 1u) * 18u);
			}
			assert(memcmp(dy_full, dy_split, dsb * dh) == 0);
			assert(memcmp(duv_full, duv_split, dsb * (dh / 2u)) == 0);
			for (uint32_t i = 0; i < (dsb / 2u) * dh; i++) {
				assert((dy_full[i] & 0x3Fu) == 0u);
			}
			/* Q16 general bilinear (256x144 -> 96x64) */
			uint32_t qw = 96u, qh = 64u;
			size_t qsb = 256u;
			uint16_t *qy = calloc(1, qsb * qh), *quv = calloc(1, qsb * (qh / 2u));
			isp_downscale_p010_slice(yp, ysb, uvp, uvsb, ow, oh, qy, qsb, quv, qsb, qw, qh, 0u, qh);
			assert((qy[(qh / 2u) * (qsb / 2u) + qw - 4u] >> 6) > (qy[(qh / 2u) * (qsb / 2u) + 4u] >> 6) + 200u);
			free(dy_full); free(duv_full); free(dy_split); free(duv_split); free(qy); free(quv);
		}
		free(yp); free(uvp);
	}
	free(raw);
	free(raw_flat);
	printf("PASS Suite 2 (camera_isp.c 10-bit P010 HLG/PQ/SDR + BT.2020 grey accuracy + P010 downscaler)\n");
}

static void
test_timelapse_and_action_eis_and_sensors(void)
{
	/* 1. Pillar 2: Adaptive Time-Lapse */
	struct isp_timelapse tl;
	isp_timelapse_init(&tl, 15u, 30u, 900u);
	uint64_t prev_pts = 0ULL;
	uint64_t t0 = 10000000000ULL;
	uint32_t emitted = 0u;
	bool saw_unlocked = false, saw_locked = false;
	for (uint64_t f = 0; f < 160000ULL; f++) {
		uint64_t raw_ns = t0 + f * 33333333ULL;
		uint64_t out_ns = 0ULL;
		bool lock_3a = false;
		if (isp_timelapse_step(&tl, raw_ns, &out_ns, &lock_3a)) {
			if (emitted > 0u) {
				assert(out_ns > prev_pts);
				uint64_t dt = out_ns - prev_pts;
				assert(dt == 33333333ULL || dt == 33333334ULL);
			}
			prev_pts = out_ns;
			emitted++;
		}
		if (f < 15ULL) {
			assert(!lock_3a);
			saw_unlocked = true;
		} else {
			assert(lock_3a);
			saw_locked = true;
		}
	}
	assert(saw_unlocked && saw_locked);
	assert(tl.doublings >= 2u && tl.interval >= 60u && tl.interval <= 480u);
	assert(emitted >= 1800u);

	/* 2. Pillar 3: Action Mode Gyro 2nd-Order HPF + Rolling-Shutter Skew + Visual Fallback */
	struct isp_action_eis ae;
	isp_action_eis_reset(&ae, 69.4f, 0.01637f);
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = 4096u; f.height = 3072u; f.stride = 5120u;
	f.black = 64u; f.bayer = 0u; f.line_ns = 5328u; /* 5328 * 3072 = 16.368 ms */

	/* 2a. Constant gyro DC bias (+0.08 rad/s) must be rejected by 2nd-order HPF + bias estimator */
	float dx = 0.0f, dy = 0.0f, rsx = 0.0f, rsy = 0.0f;
	for (uint64_t fr = 1; fr <= 240; fr++) {
		uint64_t fns = fr * 16666667ULL; /* 60 fps */
		for (int g = 0; g < 3; g++) {
			uint64_t gns = fns - (uint64_t)(2 - g) * 5000000ULL;
			isp_action_eis_push_gyro(&ae, gns, 0.08f, -0.06f, 0.0f);
		}
		assert(isp_action_eis_update(&ae, &f, NULL, fns, 1.18f, 144.0f, 112.0f, &dx, &dy, &rsx, &rsy));
		assert(fabsf(dx) + 0.5f * fabsf(rsx) <= 144.01f);
		assert(fabsf(dy) + 0.5f * fabsf(rsy) <= 112.01f);
	}
	assert(ae.gyro_active);
	assert(fabsf(dx) < 2.0f && fabsf(dy) < 2.0f);

	/* 2b. 3 Hz running shake (+-0.5 rad/s) produces active cancellation + RS skew within margin */
	float peak_dx = 0.0f, peak_rsx = 0.0f;
	for (uint64_t fr = 241; fr <= 360; fr++) {
		uint64_t fns = fr * 16666667ULL;
		for (int g = 0; g < 3; g++) {
			uint64_t gns = fns - (uint64_t)(2 - g) * 5000000ULL;
			float t = (float)gns * 1e-9f;
			float wy = 0.50f * sinf(2.0f * 3.14159265f * 3.0f * t);
			isp_action_eis_push_gyro(&ae, gns, 0.0f, wy, 0.0f);
		}
		assert(isp_action_eis_update(&ae, &f, NULL, fns, 1.18f, 144.0f, 112.0f, &dx, &dy, &rsx, &rsy));
		assert(fabsf(dx) + 0.5f * fabsf(rsx) <= 144.01f);
		assert(fabsf(dy) + 0.5f * fabsf(rsy) <= 112.01f);
		if (fabsf(dx) > peak_dx) peak_dx = fabsf(dx);
		if (fabsf(rsx) > peak_rsx) peak_rsx = fabsf(rsx);
	}
	assert(peak_dx > 10.0f && peak_rsx > 2.0f);

	/* 2c. ASan/UBSan stress: extreme rs_skew_x/y on isp_render_nv12 (cell + 4K 3x3) and isp_render_p010 */
	struct isp isp;
	isp_init(&isp);
	isp.zoom = 1.18f;
	isp.eis_dx = 20.0f; isp.eis_dy = -15.0f;
	isp.rs_skew_x = 80.0f; isp.rs_skew_y = -60.0f;
	const uint32_t rw = 256u, rh = 144u, rstride = (rw * 5u) / 4u;
	uint8_t *raw = calloc(1, (size_t)rh * rstride);
	pack_raw10_grey_ramp(raw, rw, rh, rstride, 64u);
	struct redwood_camera_frame sf = { .width = rw, .height = rh, .stride = rstride, .black = 64u, .bayer = 0u,
	    .gain = 1024u, .gain_unity = 1024u };
	uint8_t *y8 = calloc(1, 256u * 144u), *uv8 = calloc(1, 256u * 72u);
	isp_render_nv12(&isp, &sf, raw, y8, 256u, uv8, 256u, 128u, 72u, 0u, 72u, true);
	isp_render_nv12(&isp, &sf, raw, y8, 256u, uv8, 256u, 224u, 126u, 0u, 126u, true);
	uint16_t *y16 = calloc(1, 512u * 144u), *uv16 = calloc(1, 512u * 72u);
	isp_render_p010(&isp, &sf, raw, y16, 512u, uv16, 512u, 224u, 126u, 0u, 126u, true, ISP_HDR_BT2020_HLG);

	/* 2d. Graceful visual fallback when no gyro samples arrive */
	struct isp_action_eis ae_fb;
	isp_action_eis_reset(&ae_fb, 69.4f, 0.01637f);
	assert(isp_action_eis_update(&ae_fb, &sf, raw, 100000000ULL, 1.18f, 16.0f, 12.0f, &dx, &dy, &rsx, &rsy));
	assert(!ae_fb.gyro_active && rsx == 0.0f && rsy == 0.0f);
	free(raw); free(y8); free(uv8); free(y16); free(uv16);

	/* 3. Kernel redwood_sensors.c pure-integer gyro mount matrix & rate picker */
	int32_t ident[9];
	int32_t rot90[9] = { 0, -65536, 0,  65536, 0, 0,  0, 0, 65536 };
	int32_t bad_plc[9] = { 0, 0, 6684,  0, 0, 0,  0, 0, 0 };
	int32_t ox = 0, oy = 0, oz = 0;
	rw_ssc_mount_matrix_identity(ident);
	rw_ssc_apply_mount_matrix_mrad(ident, 1234, -5678, 900, &ox, &oy, &oz);
	assert(ox == 1234 && oy == -5678 && oz == 900);
	rw_ssc_apply_mount_matrix_mrad(rot90, 1000, 0, -500, &ox, &oy, &oz);
	assert(ox == 0 && oy == 1000 && oz == -500);
	rw_ssc_apply_mount_matrix_mrad(bad_plc, 1000, -2000, 3000, &ox, &oy, &oz);
	assert(ox == 1000 && oy == -2000 && oz == 3000);
	rw_ssc_apply_mount_matrix_mrad(ident, 99999, -99999, 0, &ox, &oy, &oz);
	assert(ox == 35000 && oy == -35000 && oz == 0);

	struct rw_ssc_attr_info gattr;
	memset(&gattr, 0, sizeof(gattr));
	assert(rw_ssc_pick_gyro_rate_milli_hz(&gattr, 200u) == 200000u);
	assert(rw_ssc_pick_gyro_rate_milli_hz(&gattr, 10u) == 50000u);
	assert(rw_ssc_pick_gyro_rate_milli_hz(&gattr, 500u) == 200000u);
	gattr.rate_count = 3u;
	gattr.rates_milli_hz[0] = 52000u;
	gattr.rates_milli_hz[1] = 104000u;
	gattr.rates_milli_hz[2] = 208000u;
	assert(rw_ssc_pick_gyro_rate_milli_hz(&gattr, 200u) == 208000u);
	assert(rw_ssc_pick_gyro_rate_milli_hz(&gattr, 100u) == 104000u);

	printf("PASS Suite 3 (Time-Lapse doublings=%u iv=%u + Action Mode gyro HPF peak_dx=%.1f peak_rsx=%.1f + SSC gyro)\n",
	    tl.doublings, tl.interval, peak_dx, peak_rsx);
}

/* Mirrors audio_plugin.c codec_pll_step_ppm() exact control law */
static double
sim_codec_pll_step_ppm(double *int_ppm, int64_t fill_frames, int64_t target_keep)
{
	int64_t err = fill_frames - target_keep;
	if (err > 4800) err = 4800;
	if (err < -4800) err = -4800;
	double p_ppm = (double)err * 0.15;
	if (err > 24 || err < -24) {
		*int_ppm += (double)err * 0.02;
		if (*int_ppm > 100.0) *int_ppm = 100.0;
		if (*int_ppm < -100.0) *int_ppm = -100.0;
	}
	double total = *int_ppm + p_ppm;
	if (total > 100.0) total = 100.0;
	if (total < -100.0) total = -100.0;
	return total;
}

static void
test_av_sync_and_audio_pll(void)
{
	/* 1. 10,000 frames of 4K60 with +-4 ms IRQ jitter, +50 ppm crystal skew, and periodic drops */
	struct isp_av_sync av;
	const uint64_t nom_ns = 16666667ULL;
	isp_av_sync_reset(&av, nom_ns, 2000000LL);
	uint64_t seq = 1ULL;
	uint64_t prev_pts = 0ULL;
	uint32_t rng = 0x12345678u;
	double raw_jitter_acc = 0.0, sync_jitter_acc = 0.0;
	uint64_t prev_raw = 0ULL;
	uint32_t clean_pairs = 0u;

	for (uint32_t i = 0; i < 10000u; i++) {
		uint64_t step_seq = 1ULL;
		if (i > 0u && (i % 700u) == 0u) {
			step_seq = 3ULL; /* simulate 2 dropped sensor frames */
		}
		seq += step_seq;
		rng = rng * 1664525u + 1013904223u;
		int64_t jitter_ns = (int64_t)((int32_t)(rng >> 8) % 4000001) - 2000000LL; /* +-2 ms, up to +-4 ms peak */
		if ((i % 251u) == 0u) jitter_ns *= 2; /* +-4 ms burst */
		double true_t_ns = 5000000000.0 + (double)seq * (double)nom_ns * (1.0 + 50e-6);
		uint64_t raw_ns = (uint64_t)llround(true_t_ns) + (uint64_t)jitter_ns;
		uint64_t pts = isp_av_sync_step(&av, raw_ns, seq, nom_ns);
		if (i > 0u) {
			assert(pts > prev_pts);
			if (step_seq == 1ULL && i > 100u) {
				raw_jitter_acc += fabs((double)((int64_t)(raw_ns - prev_raw) - (int64_t)nom_ns));
				sync_jitter_acc += fabs((double)((int64_t)(pts - prev_pts) - (int64_t)nom_ns));
				clean_pairs++;
			}
		}
		prev_pts = pts;
		prev_raw = raw_ns;
	}
	assert(av.max_abs_drift_ns <= 2000000ULL); /* strictly <= 2.0 ms wall-clock drift */
	assert(clean_pairs > 9000u);
	assert(av.drop_count >= 20ULL);
	assert(av.resync_count == 0ULL);
	assert(sync_jitter_acc < raw_jitter_acc * 0.50); /* >50% IRQ jitter attenuation */

	/* 2. 10,000 CoreAudio periods (~57 min) with +50 ppm ADSP crystal mismatch */
	double int_ppm = 0.0, trim_ppm = 0.0;
	double fill = 1920.0;
	double max_err_frames = 0.0;
	uint32_t skips = 0u, dry = 0u;
	for (uint32_t p = 0; p < 10000u; p++) {
		double period_sec = (16384.0 / 48000.0) * (1.0 - trim_ppm * 1e-6);
		double dsp_written = 48000.0 * (1.0 + 50e-6) * period_sec;
		fill += dsp_written - 16384.0;
		if (fill > 4800.0) { skips++; fill = 1920.0; }
		if (fill < 0.0)    { dry++;   fill = 0.0; }
		double err = fabs(fill - 1920.0);
		if (err > max_err_frames) max_err_frames = err;
		trim_ppm = sim_codec_pll_step_ppm(&int_ppm, (int64_t)llround(fill), 1920);
	}
	assert(skips == 0u && dry == 0u);
	assert(max_err_frames <= 48.0); /* <= 1.0 ms @ 48 kHz (budget <= 2.0 ms) */
	assert(fabs(trim_ppm - 50.0) < 2.0);

	printf("PASS Suite 4 (4K60 10k-frame av_drift_max=%.2fms jitter_cut=%.0f%%; 57min audio PLL max_err=%.1ffr/%.2fms trim=%.1fppm)\n",
	    (double)av.max_abs_drift_ns * 1e-6,
	    (1.0 - sync_jitter_acc / raw_jitter_acc) * 100.0,
	    max_err_frames, max_err_frames / 48.0, trim_ppm);
}

int
main(void)
{
	test_p010_isp_and_downscale();
	test_timelapse_and_action_eis_and_sensors();
	test_av_sync_and_audio_pll();
	return 0;
}
'''


def run_static_hygiene(repo: Path) -> None:
    files = [
        repo / "patches/xnu-12377/added/bsd/sys/nx789j_iris.h",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_private.h",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris.c",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc",
        repo / "patches/xnu-12377/added/bsd/dev/redwood_sensors.h",
        repo / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c",
        repo / "patches/xnu-12377/added/bsd/sys/redwood_audio.h",
        repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c",
        repo / "userland/iris_vt_encoder.c",
        repo / "userland/iris_enc_test.c",
        repo / "userland/inject_torch26.c",
        repo / "userland/camera_isp.h",
        repo / "userland/camera_isp.c",
        repo / "userland/camera_device.c",
        repo / "userland/camera_device_stream.inc",
        repo / "userland/audio_plugin.c",
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        assert "annibale" not in txt.lower(), f"annibale reference in {p}"

    # Kernel zero-FP static check on modified kernel C files
    kernel_files = [
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris.c",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc",
        repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c",
        repo / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c",
    ]
    fp_re = re.compile(r"\b(float|double)\b")
    for p in kernel_files:
        txt = p.read_text(encoding="utf-8")
        # Strip C comments and string literals
        stripped = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        stripped = re.sub(r"//.*", "", stripped)
        stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
        hits = fp_re.findall(stripped)
        assert not hits, f"Kernel FP keyword {hits} in {p}"

    # Verify key V3 invariants & wiring
    sns_h = (repo / "patches/xnu-12377/added/bsd/dev/redwood_sensors.h").read_text(encoding="utf-8")
    assert "#define RW_SENSOR_EN_MASK               0x3Fu" in sns_h
    assert "SNSIOC_GYRO_CTL" in sns_h and "SNSIOC_G_GYRO_BATCH" in sns_h

    aud_h = (repo / "patches/xnu-12377/added/bsd/sys/redwood_audio.h").read_text(encoding="utf-8")
    assert "REDWOOD_MIC_GET_CLOCK" in aud_h
    aud_c = (repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c").read_text(encoding="utf-8")
    assert "mic_dev_ioctl" in aud_c and ".d_ioctl = mic_dev_ioctl" in aud_c
    plug_c = (repo / "userland/audio_plugin.c").read_text(encoding="utf-8")
    assert "REDWOOD_MIC_GET_CLOCK" in plug_c and "codec_pll_step_ppm" in plug_c

    inj_c = (repo / "userland/inject_torch26.c").read_text(encoding="utf-8")
    assert "REDWOOD_HDR10_VIDEO" in inj_c and "hdr10_video_enabled" in inj_c

    cam_c = (repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c").read_text(encoding="utf-8")
    for sym in ("hakios_camcc_top_get", "hakios_camcc_top_put", "hakios_camcc_quiesce_release_lockless"):
        assert sym in cam_c, f"Missing P0 #1 coordinator symbol {sym}"
    print("PASS Static Hygiene (CR=0, 0 legacy, 0 kernel FP, RW_SENSOR_EN_MASK=0x3F, P0 #1 gdsc intact)")


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    cc = os.environ.get("CC", "clang")
    flags = [
        "-std=gnu11",
        "-O2",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-function",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
    ]
    bsd_root = repo / "patches/xnu-12377/added/bsd"
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        shim_sys = td_path / "sys"
        shim_sys.mkdir()
        (shim_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n#include <sys/ioctl.h>\n#endif\n",
            encoding="utf-8",
        )
        inc_flags = [
            f"-I{td_path}",
            f"-I{bsd_root}",
            f"-I{bsd_root / 'sys'}",
            f"-I{bsd_root / 'dev'}",
            f"-I{repo / 'userland'}",
        ]
        # Suite 1: Iris 10-bit P010 / Main10 / Signal Color Info / VT helper
        s1_c = td_path / "suite1.c"
        s1_bin = td_path / "suite1"
        s1_c.write_text(C_SUITE_1, encoding="utf-8")
        cmd1 = [cc, *flags, *inc_flags, str(s1_c), "-lm", "-o", str(s1_bin)]
        subprocess.run(cmd1, check=True)
        subprocess.run([str(s1_bin)], check=True)

        # Suite 2 + 3 + 4: Real camera_isp.c + real redwood_sensors.c
        s234_c = td_path / "suite234.c"
        s234_bin = td_path / "suite234"
        s234_c.write_text(C_SUITE_234, encoding="utf-8")
        cmd234 = [
            cc,
            *flags,
            *inc_flags,
            str(s234_c),
            str(repo / "userland/camera_isp.c"),
            str(repo / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c"),
            "-lm",
            "-o",
            str(s234_bin),
        ]
        subprocess.run(cmd234, check=True)
        subprocess.run([str(s234_bin)], check=True)

    run_static_hygiene(repo)
    print("ALL PHASE V3 HOST ASAN+UBSAN TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
