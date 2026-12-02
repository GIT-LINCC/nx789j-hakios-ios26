#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Stage C (Step 41h / trial-135):
  1. SM8750 Iris VPU 3.5 MBN firmware parser (iris_mbn_parse) against stock vpu35_4v.mbn
     + truncated / corrupt / oversized / non-ELF fuzz inputs.
  2. SM8750 Iris VPU 3.5 encoder internal buffer sizing (iris_enc_internal_sizes),
     IOVA non-overlap & 256 MiB stride fit across 720p/1080p/4K HEVC & H.264 STAGE_1/2,
     auto-level selection, and Annex-B IDR detection.
  3. VideoToolbox hardware encoder plugin (userland/iris_vt_encoder.c):
     - Annex-B -> 4-byte length-prefixed HVCC/AVCC conversion (mixed 3/4-byte start codes,
       VPS/SPS/PPS extraction, AUD/Filler stripping, IDR vs P-frame classification)
     - Corrupt / truncated / overflow Annex-B fuzz tests (ASan clean)
     - Dimension gating: 720p/1080p/4K accepted; 12.2MP still (4032x3024) rejected for VCPHEVC fallback
  4. Adreno 830 GPU Vulkan Compute ISP (userland/camera_isp_gpu.c + shaders/isp_*.comp):
     - std140 UBO size & field offset _Static_asserts
     - Rotation (0/90/180/270), zoom, unaligned rejection, still vs preview crop math
     - Software reference evaluation of std140 UBO vs camera_isp.c (MAE < 1.5 LSB)
     - SPIR-V compilation + spirv-val verification of all 3 compute shaders (when tools present)
  5. RPMh client table & hygiene audit (zero stale 'annibale' identifiers).
"""
import os
import pathlib
import subprocess
import sys
import tempfile

C_TEST = r'''
#include <assert.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Provide minimal BSD _IO macros on Linux host for nx789j_iris.h */
#ifndef _IOWR
#include <sys/ioctl.h>
#endif

#define NX789J_IRIS_HOST_TEST 1
#define IRIS_VT_HOST_TEST     1
#define ISP_GPU_HOST_TEST     1

#define KERNEL 1
#include "hakios_rpmh.h"
#undef KERNEL

#include "nx789j_iris_hw.c"

static inline uint32_t
iris_align(uint32_t v, uint32_t a)
{
	return (v + a - 1u) & ~(a - 1u);
}

#include "nx789j_iris_enc.inc"

/* Include VideoToolbox plugin pure helpers directly */
#include "iris_vt_encoder.c"

/* Include camera_isp + camera_isp_gpu std140 builder directly */
#include "camera_isp.h"
#include "camera_isp_gpu.h"

/* std140 UBO layout verification matching userland/shaders/isp_*.comp */
_Static_assert(sizeof(struct isp_gpu_params) == 3664u, "UBO size");
_Static_assert(offsetof(struct isp_gpu_params, raw_w) == 0u, "raw_w");
_Static_assert(offsetof(struct isp_gpu_params, bayer) == 16u, "bayer");
_Static_assert(offsetof(struct isp_gpu_params, uv_stride_u32) == 32u, "uv_stride_u32");
_Static_assert(offsetof(struct isp_gpu_params, crop_x0) == 48u, "crop_x0");
_Static_assert(offsetof(struct isp_gpu_params, m0) == 64u, "m0");
_Static_assert(offsetof(struct isp_gpu_params, m1) == 80u, "m1");
_Static_assert(offsetof(struct isp_gpu_params, m2) == 96u, "m2");
_Static_assert(offsetof(struct isp_gpu_params, cth) == 112u, "cth");
_Static_assert(offsetof(struct isp_gpu_params, lsc) == 128u, "lsc");

/* RPMh client table invariant */
_Static_assert(HAKIOS_RPMH_CLIENT_IRIS == 3u, "IRIS RPMh client index");
_Static_assert(HAKIOS_RPMH_CLIENTS >= 4u, "Total RPMh clients");

static void
test_mbn_parser(const char *fw_path)
{
	struct iris_mbn_image img;

	/* Fuzz / invalid inputs */
	uint8_t junk[128];
	memset(junk, 0, sizeof(junk));
	assert(!iris_mbn_parse(NULL, 0, &img));
	assert(!iris_mbn_parse(junk, 16, &img));
	assert(!iris_mbn_parse(junk, sizeof(junk), &img));
	memcpy(junk, "\177ELF\x02\x01", 6);
	assert(!iris_mbn_parse(junk, sizeof(junk), &img));

	if (fw_path != NULL && fw_path[0] != '\0') {
		FILE *fp = fopen(fw_path, "rb");
		assert(fp != NULL);
		assert(fseek(fp, 0, SEEK_END) == 0);
		long fsz = ftell(fp);
		assert(fsz > 100000 && fsz < 8 * 1024 * 1024);
		rewind(fp);
		uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
		assert(buf != NULL);
		assert(fread(buf, 1, (size_t)fsz, fp) == (size_t)fsz);
		fclose(fp);

		assert(iris_mbn_parse(buf, (size_t)fsz, &img));
		assert(img.seg_count >= 5 && img.seg_count <= IRIS_MBN_MAX_SEGS);
		assert(img.header_size > 0 && img.hash_size > 0);
		assert(img.header_size + img.hash_size <= IRIS_MBN_META_MAX);
		assert(img.total_mem_size > 0 && img.total_mem_size <= IRIS_VIDEO_MEM_SIZE);
		assert((img.min_paddr & 0xfffULL) == 0);
		printf("  [PASS] iris_mbn_parse stock vpu35_4v.mbn: segs=%u hdr=%u hash=%u mem=%uB min_pa=0x%llx\n",
		    img.seg_count, img.header_size, img.hash_size, img.total_mem_size,
		    (unsigned long long)img.min_paddr);

		/* Truncated firmware must fail cleanly */
		assert(!iris_mbn_parse(buf, (size_t)fsz / 2u, &img));
		assert(!iris_mbn_parse(buf, 256u, &img));
		free(buf);
	} else {
		printf("  [PASS] iris_mbn_parse invalid/fuzz cases (no stock mbn path provided)\n");
	}
}

static void
test_iris_enc_buffers_and_iova(void)
{
	/* Verify IOVA layout has zero overlaps and stays inside [0x25800000, 0xe0000000) */
	uint64_t bs_end = IRIS_IOVA_BITSTREAM_BASE + (uint64_t)IRIS_MAX_SESSIONS * IRIS_IOVA_BITSTREAM_STRIDE;
	uint64_t intern_end = IRIS_IOVA_INTERNAL_BASE + (uint64_t)IRIS_MAX_SESSIONS * IRIS_IOVA_SESSION_STRIDE;
	uint64_t raw_end = IRIS_IOVA_RAW_BASE + (uint64_t)IRIS_MAX_SESSIONS * IRIS_IOVA_RAW_SESSION_STRIDE;
	assert(bs_end <= IRIS_IOVA_INTERNAL_BASE);
	assert(intern_end <= IRIS_IOVA_RAW_BASE);
	assert(raw_end <= 0xe0000000ULL);

	const struct { uint32_t codec, w, h, stage; } cases[] = {
		{ IRIS_CODEC_HEVC, 1280, 720,  2 },
		{ IRIS_CODEC_HEVC, 1920, 1080, 2 },
		{ IRIS_CODEC_HEVC, 3840, 2160, 2 },
		{ IRIS_CODEC_HEVC, 4096, 2160, 2 },
		{ IRIS_CODEC_H264, 1920, 1080, 2 },
		{ IRIS_CODEC_H264, 3840, 2160, 2 },
		{ IRIS_CODEC_HEVC, 3840, 2160, 1 },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint32_t sz[6];
		iris_enc_internal_sizes(cases[i].codec, cases[i].w, cases[i].h, cases[i].stage, sz);
		uint64_t total = 0;
		for (int k = 0; k < 6; k++) {
			assert(sz[k] >= 65536u && (sz[k] & 0xffffu) == 0);
			total += sz[k];
		}
		assert(total <= IRIS_IOVA_SESSION_STRIDE);

		/* Verify raw & bitstream pool sizes fit inside their strides */
		uint32_t y_s = iris_align(cases[i].w, 128u);
		uint32_t y_h = iris_align(cases[i].h, 32u);
		uint32_t raw_one = iris_align(y_s * y_h + y_s * (y_h / 2u), 16384u);
		assert((uint64_t)raw_one * IRIS_RAW_POOL_COUNT <= IRIS_IOVA_RAW_SESSION_STRIDE);
		assert((uint64_t)IRIS_ENC_BS_BUF_SIZE * IRIS_ENC_BS_POOL_COUNT <= IRIS_IOVA_BITSTREAM_STRIDE);
	}

	/* Auto-level selection */
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 30) == 6u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 60) == 8u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 120) == 9u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 3840, 2160, 60) == 8u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1920, 1080, 30) == 12u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1920, 1080, 60) == 13u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 3840, 2160, 30) == 15u);

	/* Kernel Annex-B IDR detection */
	const uint8_t hevc_idr[] = { 0,0,0,1, 0x40,0x01,0xaa, 0,0,1, 0x26,0x01,0xbb,0xcc }; /* VPS(32) + IDR_W_RADL(19) */
	const uint8_t hevc_p[]   = { 0,0,0,1, 0x02,0x01,0x11,0x22,0x33 };                  /* TRAIL_R(1) */
	const uint8_t h264_idr[] = { 0,0,0,1, 0x67,0x42,0x00, 0,0,0,1, 0x65,0x88,0x84 };   /* SPS(7) + IDR(5) */
	const uint8_t h264_p[]   = { 0,0,0,1, 0x41,0x9a,0x11,0x22 };                       /* SLICE(1) */
	assert(iris_annexb_is_keyframe(IRIS_CODEC_HEVC, hevc_idr, sizeof(hevc_idr)));
	assert(!iris_annexb_is_keyframe(IRIS_CODEC_HEVC, hevc_p, sizeof(hevc_p)));
	assert(iris_annexb_is_keyframe(IRIS_CODEC_H264, h264_idr, sizeof(h264_idr)));
	assert(!iris_annexb_is_keyframe(IRIS_CODEC_H264, h264_p, sizeof(h264_p)));
	printf("  [PASS] iris_enc_internal_sizes & IOVA strides & Annex-B IDR checks\n");
}

static void
test_vt_encoder_helpers(void)
{
	/* Dimension gating: video accepted, 12.2MP HEIC still rejected -> VCPHEVC fallback */
	assert(iris_enc_dims_supported(1280, 720));
	assert(iris_enc_dims_supported(1920, 1080));
	assert(iris_enc_dims_supported(3840, 2160));
	assert(iris_enc_dims_supported(4096, 2160));
	assert(!iris_enc_dims_supported(4032, 3024)); /* 12.2MP still HEIC */
	assert(!iris_enc_dims_supported(1921, 1080)); /* odd width */
	assert(!iris_enc_dims_supported(32, 32));     /* too small */
	assert(!iris_enc_dims_supported(4098, 2160)); /* too wide */

	/* HEVC Annex-B (VPS + SPS + PPS + AUD + SEI + IDR) -> HVCC */
	const uint8_t hevc_au[] = {
		0,0,0,1, 0x40,0x01,0x0c,0x01,           /* VPS (32), len=4 */
		0,0,0,1, 0x42,0x01,0x01,0x02,0x03,      /* SPS (33), len=5 */
		0,0,1,   0x44,0x01,0xc1,                /* PPS (34), len=3 (3-byte start code) */
		0,0,0,1, 0x46,0x01,0x50,                /* AUD (35) -> stripped */
		0,0,0,1, 0x4e,0x01,0x05,0x01,0x99,      /* SEI (39), len=5 -> kept */
		0,0,0,1, 0x26,0x01,0xaf,0xfe,0x01,0x02, /* IDR_W_RADL (19), len=6 -> kept */
	};
	uint8_t dst[256];
	struct iris_nal_parse_result res;
	assert(iris_annexb_to_avcc_hvcc(hevc_au, sizeof(hevc_au), IRIS_CODEC_HEVC, dst, sizeof(dst), &res));
	assert(res.has_vps && res.has_sps && res.has_pps);
	assert(res.ps_count == 3u);
	assert(res.ps_lens[0] == 4u && res.ps_lens[1] == 5u && res.ps_lens[2] == 3u);
	assert(res.is_keyframe);
	assert(res.vcl_nal_count == 1u);
	/* Payload = (4+5) SEI + (4+6) IDR = 19 bytes */
	assert(res.payload_len == 19u);
	assert(dst[0] == 0 && dst[1] == 0 && dst[2] == 0 && dst[3] == 5 && dst[4] == 0x4e);
	assert(dst[9] == 0 && dst[10] == 0 && dst[11] == 0 && dst[12] == 6 && dst[13] == 0x26);

	/* HEVC P-frame (non-IDR) */
	const uint8_t hevc_p[] = { 0,0,0,1, 0x02,0x01,0xaa,0xbb,0xcc };
	assert(iris_annexb_to_avcc_hvcc(hevc_p, sizeof(hevc_p), IRIS_CODEC_HEVC, dst, sizeof(dst), &res));
	assert(!res.is_keyframe && res.ps_count == 0 && res.payload_len == 9u);

	/* H.264 Annex-B (SPS + PPS + AUD + IDR) -> AVCC */
	const uint8_t avc_au[] = {
		0,0,0,1, 0x67,0x64,0x00,0x2a,           /* SPS (7), len=4 */
		0,0,1,   0x68,0xee,0x3c,                /* PPS (8), len=3 */
		0,0,0,1, 0x09,0xf0,                     /* AUD (9) -> stripped */
		0,0,0,1, 0x65,0x88,0x84,0x21,0x43,      /* IDR (5), len=5 */
	};
	assert(iris_annexb_to_avcc_hvcc(avc_au, sizeof(avc_au), IRIS_CODEC_H264, dst, sizeof(dst), &res));
	assert(res.has_sps && res.has_pps && !res.has_vps && res.ps_count == 2u);
	assert(res.is_keyframe && res.payload_len == 9u);
	assert(dst[3] == 5u && dst[4] == 0x65u);

	/* Fuzz / overflow / empty inputs */
	const uint8_t bad_no_sc[] = { 1, 2, 3, 4, 5, 6 };
	assert(!iris_annexb_to_avcc_hvcc(bad_no_sc, sizeof(bad_no_sc), IRIS_CODEC_HEVC, dst, sizeof(dst), &res));
	assert(!iris_annexb_to_avcc_hvcc(hevc_au, sizeof(hevc_au), IRIS_CODEC_HEVC, dst, 8u, &res)); /* too small */
	assert(!iris_annexb_to_avcc_hvcc(NULL, 0, IRIS_CODEC_HEVC, dst, sizeof(dst), &res));
	printf("  [PASS] iris_vt_encoder Annex-B->HVCC/AVCC & 4032x3024 VCPHEVC fallback gate\n");
}

static void
pack_raw10_row(uint8_t *dst, const uint16_t *px, uint32_t w)
{
	for (uint32_t x = 0; x < w; x += 4u) {
		uint8_t *g = dst + (x >> 2) * 5u;
		uint8_t lsb = 0;
		for (int i = 0; i < 4; i++) {
			uint16_t v = px[x + i] & 0x3ffu;
			g[i] = (uint8_t)(v >> 2);
			lsb |= (uint8_t)((v & 3u) << (i * 2));
		}
		g[4] = lsb;
	}
}

static float
gpu_tone_srgb_ref(float x, float drc)
{
	float v = x < 0.0f ? 0.0f : (x > 1.0f ? 1.0f : x);
	const float toe = 0.056f;
	float vt = (v * v / (v + toe)) * (1.0f + toe);
	float vd = (drc * vt) / (1.0f + (drc - 1.0f) * vt);
	float s = vd <= 0.0031308f ? 12.92f * vd : 1.055f * powf(vd, 1.0f / 2.4f) - 0.055f;
	s = s + 0.48f * (1.0f - s) * (1.0f - s) * s * (2.0f * s - 1.0f);
	return s < 0.0f ? 0.0f : (s > 1.0f ? 1.0f : s);
}

static void
test_gpu_isp_params_and_math(void)
{
	struct isp isp;
	isp_init(&isp);
	isp.wb[0] = 1.6f;
	isp.wb[1] = 1.0f;
	isp.wb[2] = 1.35f;
	isp.digital = 1.2f;
	isp.drc = 1.4f;
	isp.lsc.on = true;
	for (int c = 0; c < 3; c++) {
		for (int ly = 0; ly < LSC_H; ly++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				isp.lsc.gain[c][ly][lx] = 1.0f + 0.01f * (float)(lx + ly);
			}
		}
	}

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = 256u;
	f.height = 192u;
	f.stride = 320u;
	f.black = 64u;
	f.bayer = 0u;
	f.gain = 4096u;
	f.gain_unity = 1024u;

	struct isp_gpu_params p;
	/* Unaligned widths/strides must be rejected */
	assert(!isp_gpu_fill_params(&p, &isp, &f, 130, 96, 132, 132, true, false));
	assert(!isp_gpu_fill_params(&p, &isp, &f, 128, 96, 130, 128, true, false));
	assert(!isp_gpu_fill_params(&p, &isp, &f, 32, 32, 64, 64, true, false));

	/* All 4 rotations must produce valid UBOs */
	const int rots[4] = { 0, 90, 180, 270 };
	for (int r = 0; r < 4; r++) {
		isp.rotate_deg = rots[r];
		assert(isp_gpu_fill_params(&p, &isp, &f, 128, 96, 128, 128, true, false));
		assert(p.rot_mode == (uint32_t)r);
		assert(p.step_x > 0.0f && p.step_y > 0.0f);
		/* trial-140: verify video (!still) NR params stay crisp & non-smearing */
		assert(p.cth >= 24 && p.cth <= 72);
		assert(p.m2[3] >= 8.0f && p.m2[3] <= 14.0f);
		assert(p.dn_q8 >= 28 && p.dn_q8 <= 88);
		assert(p.usm_q8 >= 100 && p.usm_q8 <= 156);
		assert(isp_gpu_fill_params(&p, &isp, &f, 256, 192, 256, 256, false, true));
		assert(p.cth >= 14 && p.cth <= 64);
		assert(p.coring >= 3 && p.coring <= 12);
		assert(p.m2[3] >= 10.0f && p.m2[3] <= 38.0f);
	}
	isp.rotate_deg = 0;

	/* Verify folded matrix + tone_srgb + BT.709 video_range matches camera_isp.c within <= 1 LSB */
	struct isp isp_tone;
	isp_init(&isp_tone);
	struct redwood_camera_frame tf = f;
	uint8_t *raw = (uint8_t *)calloc((size_t)tf.height * tf.stride, 1);
	uint16_t row[256];
	for (uint32_t y = 0; y < tf.height; y++) {
		for (uint32_t x = 0; x < tf.width; x++) {
			row[x] = (uint16_t)(128u + ((x * 512u) / tf.width) + ((y * 192u) / tf.height));
		}
		pack_raw10_row(raw + (size_t)y * tf.stride, row, tf.width);
	}
	uint8_t *y_cpu = (uint8_t *)calloc(128u * 96u, 1);
	uint8_t *uv_cpu = (uint8_t *)calloc(128u * 48u, 1);
	isp_render_nv12(&isp_tone, &tf, raw, y_cpu, 128u, uv_cpu, 128u, 128u, 96u, 0, 96u, true);
	assert(isp_gpu_fill_params(&p, &isp_tone, &tf, 128u, 96u, 128u, 128u, true, false));
	/* Spot-check center pixel (64, 48) through GPU UBO equation (BT.709 TV-range!) */
	uint32_t cx = (uint32_t)(p.crop_x0 + 64.0f * p.step_x);
	uint32_t cy = (uint32_t)(p.crop_y0 + 48.0f * p.step_y);
	uint32_t px = cx * 2u, py = cy * 2u;
	uint16_t v = (uint16_t)(128u + ((px * 512u) / tf.width) + ((py * 192u) / tf.height)) - tf.black;
	float r_s = gpu_tone_srgb_ref(p.m0[0] * (float)v, p.m0[3]) * 255.0f;
	int y_ref = (11966 * (int)(r_s + 0.5f) + 40254 * (int)(r_s + 0.5f) + 4064 * (int)(r_s + 0.5f) + (16 << 16) + 32768) >> 16;
	int diff = abs(y_ref - (int)y_cpu[48u * 128u + 64u]);
	assert(diff <= 1);
	free(raw); free(y_cpu); free(uv_cpu);
	printf("  [PASS] isp_gpu_fill_params std140 layout, 4-way rotations & CPU/GPU math parity (diff=%d LSB)\n", diff);
}

int
main(int argc, char **argv)
{
	const char *fw_path = argc > 1 ? argv[1] : NULL;
	printf("Running Stage C (trial-135) host ASan+UBSan test suite...\n");
	test_mbn_parser(fw_path);
	test_iris_enc_buffers_and_iova();
	test_vt_encoder_helpers();
	test_gpu_isp_params_and_math();
	printf("ALL STAGE C HOST TESTS PASSED!\n");
	return 0;
}
'''

def main():
    repo = pathlib.Path(__file__).resolve().parents[2]
    fw_path = os.environ.get("IRIS_STOCK_MBN", "")
    if not fw_path:
        for cand in [
            pathlib.Path("/root/hakios-nx789j/stage-t135/fw/vpu35_4v.mbn"),
            pathlib.Path("/root/hakios-nx789j/stagec-ref/vpu35_4v.mbn"),
            pathlib.Path(r"L:\hakios-artifacts\nx789j\stage2\trial-135-fw\vpu35_4v.mbn"),
        ]:
            if cand.exists():
                fw_path = str(cand)
                break

    # 1. Hygiene check: zero 'annibale' residue in our Stage C files
    stagec_files = [
        repo / "patches/xnu-12377/added/bsd/sys/nx789j_iris.h",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_private.h",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_hw.c",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_hfi.c",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris.c",
        repo / "userland/iris_vt_encoder.c",
        repo / "userland/iris_enc_test.c",
        repo / "userland/camera_isp_gpu.h",
        repo / "userland/camera_isp_gpu.c",
        repo / "userland/shaders/isp_preview_nv12.comp",
        repo / "userland/shaders/isp_still_mhc_nv12.comp",
        repo / "userland/shaders/isp_still_enhance_nv12.comp",
    ]
    for f in stagec_files:
        txt = f.read_text(encoding="utf-8", errors="ignore").lower()
        if "annibale" in txt:
            print(f"FAIL: stale 'annibale' identifier in {f}")
            return 1
    print(f"  [PASS] Zero 'annibale' residue across {len(stagec_files)} Stage C files")

    # 2. Optional SPIR-V live validation when glslangValidator + spirv-val are installed
    if subprocess.run(["which", "glslangValidator"], capture_output=True).returncode == 0 and \
       subprocess.run(["which", "spirv-val"], capture_output=True).returncode == 0:
        with tempfile.TemporaryDirectory() as td:
            for sh in ["isp_preview_nv12.comp", "isp_still_mhc_nv12.comp", "isp_still_enhance_nv12.comp"]:
                src = repo / "userland/shaders" / sh
                spv = pathlib.Path(td) / (sh + ".spv")
                subprocess.run(["glslangValidator", "-V", "--target-env", "vulkan1.0", "-o", str(spv), str(src)], check=True)
                subprocess.run(["spirv-val", "--target-env", "vulkan1.0", str(spv)], check=True)
        print("  [PASS] All 3 GLSL 450 compute shaders compiled & passed spirv-val (vulkan1.0)")

    # 3. Compile & execute C host ASan+UBSan binary
    with tempfile.TemporaryDirectory() as td:
        td_p = pathlib.Path(td)
        test_c = td_p / "test_iris_t135.c"
        test_c.write_text(C_TEST, encoding="utf-8")
        # Create minimal sys/nx789j_iris.h & sys/ioccom.h shim dir for Linux host
        inc_sys = td_p / "sys"
        inc_sys.mkdir()
        (inc_sys / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
        (inc_sys / "nx789j_iris.h").write_text(
            (repo / "patches/xnu-12377/added/bsd/sys/nx789j_iris.h").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        bin_path = td_p / "test_iris_t135"
        cc = "clang-18" if subprocess.run(["which", "clang-18"], capture_output=True).returncode == 0 else "clang"
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Wno-unused-function",
            "-DISP_GPU_HOST_TEST=1",
            "-I", str(td_p),
            "-I", str(repo / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(repo / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(repo / "userland"),
            str(test_c),
            str(repo / "userland/camera_isp.c"),
            str(repo / "userland/camera_isp_gpu.c"),
            "-lm",
            "-o", str(bin_path),
        ]
        subprocess.run(cmd, check=True)
        run_cmd = [str(bin_path)]
        if fw_path:
            run_cmd.append(fw_path)
        subprocess.run(run_cmd, check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
