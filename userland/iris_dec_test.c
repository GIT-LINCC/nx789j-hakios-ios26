// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Standalone verification tool for SM8750 Iris VPU v3.5 hardware video decoding
 * (/dev/redwood-iris) and system-wide native VideoToolbox plugin auto-loading
 * (/System/Library/VideoDecoders/H8.videodecoder -> /redwood/lib/libredwood-vt.dylib).
 *
 * Intentionally links ONLY Apple public frameworks (no static copy of iris_vt_decoder.c
 * or iris_vt_encoder.c) so that VTIsHardwareDecodeSupported() and VTDecompressionSessionCreate()
 * verify the exact native system-wide plugin auto-load path used by videocodecd,
 * mediaplaybackd, com.apple.WebKit.GPU, Photos, Safari, and third-party App Store apps.
 *
 * Usage:
 *   /redwood/bin/iris_dec_test               # full suite: autoload + ioctl + VT (720p/1080p-P010-PQ/HLG/4K) + reclaim
 *   /redwood/bin/iris_dec_test --autoload    # native VTIsHardwareDecodeSupported auto-load check only
 *   /redwood/bin/iris_dec_test --ioctl       # direct /dev/redwood-iris ioctl tests only
 *   /redwood/bin/iris_dec_test --vt          # VideoToolbox encode->decode HW tests only
 *   /redwood/bin/iris_dec_test --p010        # 1080p 10-bit P010 HDR10 PQ ioctl + VT only
 *   /redwood/bin/iris_dec_test --hlg         # 1080p 10-bit P010 BT.2020 HLG ioctl + VT only
 *   /redwood/bin/iris_dec_test --4k          # 4K (3840x2160) HEVC ioctl + VT only
 *   /redwood/bin/iris_dec_test --p010-4k     # 4K 10-bit P010 HDR10 PQ + BT.2020 HLG stress test
 *   /redwood/bin/iris_dec_test --hlg-4k      # 4K 10-bit P010 BT.2020 HLG ioctl + VT only
 *   /redwood/bin/iris_dec_test --reclaim     # abnormal exit (fork + _exit) dma_live=0/rpmh_active=0 reclaim check
 *   /redwood/bin/iris_dec_test --software    # force software VT decoder baseline comparison
 *   /redwood/bin/iris_dec_test --direct      # allow fallback dlopen(/redwood/lib/libredwood-vt.dylib)
 */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <mach/mach_time.h>

#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>

#include "../patches/xnu-12377/added/bsd/sys/nx789j_iris.h"

#define PIXFMT_P010_VIDEO ((OSType)0x78343230u) /* 'x420' */
#define PIXFMT_P010_FULL  ((OSType)0x78663230u) /* 'xf20' */

static mach_timebase_info_data_t g_test_tb;
static pthread_once_t g_test_tb_once = PTHREAD_ONCE_INIT;

static void
init_test_timebase(void)
{
	mach_timebase_info(&g_test_tb);
	if (g_test_tb.numer == 0 || g_test_tb.denom == 0) {
		g_test_tb.numer = 1;
		g_test_tb.denom = 1;
	}
}

static uint64_t
now_us(void)
{
	pthread_once(&g_test_tb_once, init_test_timebase);
	uint64_t ticks = mach_absolute_time();
	uint64_t n = (uint64_t)g_test_tb.numer;
	uint64_t d = (uint64_t)g_test_tb.denom;
	uint64_t q = ticks / d;
	uint64_t r = ticks % d;
	uint64_t ns = (q > UINT64_MAX / n) ? UINT64_MAX : (q * n);
	uint64_t rem = (r > UINT64_MAX / n) ? (UINT64_MAX / d) : ((r * n) / d);
	ns = (ns <= UINT64_MAX - rem) ? (ns + rem) : UINT64_MAX;
	return ns / 1000ULL;
}

struct iris_diag_snap {
	bool     valid;
	uint32_t fw;
	uint32_t hw;
	uint32_t active;
	uint32_t enc_sess;
	uint64_t enc_frames;
	uint32_t dec_sess;
	uint64_t dec_frames;
	int32_t  last_err;
	uint32_t rpmh_active;
	uint32_t dma_live;
	uint32_t mc0_kbps;
	bool     has_mc0_kbps;
	char     raw[384];
};

static bool
parse_diag_u64(const char *s, const char *key, uint64_t *out)
{
	const char *p = strstr(s, key);
	if (p == NULL) {
		return false;
	}
	p += strlen(key);
	char *end = NULL;
	unsigned long long v = strtoull(p, &end, 10);
	if (end == p) {
		return false;
	}
	*out = (uint64_t)v;
	return true;
}

static bool
parse_diag_i32(const char *s, const char *key, int32_t *out)
{
	const char *p = strstr(s, key);
	if (p == NULL) {
		return false;
	}
	p += strlen(key);
	char *end = NULL;
	long v = strtol(p, &end, 10);
	if (end == p) {
		return false;
	}
	*out = (int32_t)v;
	return true;
}

static bool
read_iris_diag(struct iris_diag_snap *snap)
{
	memset(snap, 0, sizeof(*snap));
	size_t sz = sizeof(snap->raw) - 1u;
	if (sysctlbyname("hw.nx789j_iris_diag", snap->raw, &sz, NULL, 0) != 0) {
		return false;
	}
	uint64_t v = 0;
	if (parse_diag_u64(snap->raw, "fw=", &v)) snap->fw = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "hw=", &v)) snap->hw = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "active=", &v)) snap->active = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "enc_sess=", &v)) snap->enc_sess = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "enc_frames=", &v)) snap->enc_frames = v;
	if (parse_diag_u64(snap->raw, "dec_sess=", &v)) snap->dec_sess = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "dec_frames=", &v)) snap->dec_frames = v;
	(void)parse_diag_i32(snap->raw, "last_err=", &snap->last_err);
	if (parse_diag_u64(snap->raw, "rpmh_active=", &v)) snap->rpmh_active = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "dma_live=", &v)) snap->dma_live = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "mc0_kbps=", &v)) {
		snap->mc0_kbps = (uint32_t)v;
		snap->has_mc0_kbps = true;
	}
	snap->valid = true;
	return true;
}

struct iris_stats_snap {
	bool     valid;
	uint32_t fw;
	uint32_t hw;
	uint32_t active;
	uint32_t p010_sess;
	uint64_t p010_enc;
	uint64_t p010_dec;
	uint32_t faults;
	uint32_t hangs;
	uint32_t timeouts;
	uint32_t oob_drops;
	uint32_t corrupt_frames;
	uint32_t smmu_tables;
	uint32_t smmu_l3_batches;
	uint32_t smmu_tlb_syncs;
	uint32_t smmu_tlb_fails;
	uint32_t dma_live;
	uint32_t rpmh_active;
	uint32_t mc0_kbps;
	int32_t  last_err;
	uint64_t dma_pool_hits;
	char     raw[512];
};

static bool
read_iris_stats(struct iris_stats_snap *snap)
{
	memset(snap, 0, sizeof(*snap));
	size_t sz = sizeof(snap->raw) - 1u;
	if (sysctlbyname("hw.nx789j_iris_stats", snap->raw, &sz, NULL, 0) != 0) {
		return false;
	}
	uint64_t v = 0;
	if (parse_diag_u64(snap->raw, "fw=", &v)) snap->fw = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "hw=", &v)) snap->hw = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "active=", &v)) snap->active = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "p010_sess=", &v)) snap->p010_sess = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "p010_enc=", &v)) snap->p010_enc = v;
	if (parse_diag_u64(snap->raw, "p010_dec=", &v)) snap->p010_dec = v;
	if (parse_diag_u64(snap->raw, "faults=", &v)) snap->faults = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "hangs=", &v)) snap->hangs = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "timeouts=", &v)) snap->timeouts = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "oob_drops=", &v)) snap->oob_drops = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "corrupt_frames=", &v)) snap->corrupt_frames = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "smmu_tables=", &v)) snap->smmu_tables = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "smmu_l3_batches=", &v)) snap->smmu_l3_batches = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "smmu_tlb_syncs=", &v)) snap->smmu_tlb_syncs = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "smmu_tlb_fails=", &v)) snap->smmu_tlb_fails = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "dma_live=", &v)) snap->dma_live = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "rpmh_active=", &v)) snap->rpmh_active = (uint32_t)v;
	if (parse_diag_u64(snap->raw, "mc0_kbps=", &v)) snap->mc0_kbps = (uint32_t)v;
	(void)parse_diag_i32(snap->raw, "last_err=", &snap->last_err);
	if (parse_diag_u64(snap->raw, "dma_pool_hits=", &v)) snap->dma_pool_hits = v;
	snap->valid = true;
	return true;
}

static void
print_iris_stats(const char *tag, struct iris_stats_snap *out_snap)
{
	struct iris_stats_snap snap;
	if (read_iris_stats(&snap)) {
		printf("  [%s] hw.nx789j_iris_stats: %s\n", tag, snap.raw);
	}
	if (out_snap != NULL) {
		*out_snap = snap;
	}
}

static void
print_iris_diag(const char *tag, struct iris_diag_snap *out_snap)
{
	struct iris_diag_snap snap;
	if (read_iris_diag(&snap)) {
		printf("  [%s] hw.nx789j_iris_diag: %s\n", tag, snap.raw);
	} else {
		printf("  [%s] hw.nx789j_iris_diag: unavailable (errno=%d)\n", tag, errno);
	}
	if (out_snap != NULL) {
		*out_snap = snap;
	}
}

static void
fill_nv12_pattern(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t w, uint32_t h, uint32_t frame_idx)
{
	for (uint32_t r = 0; r < h; r++) {
		uint8_t *row = y + (size_t)r * y_stride;
		uint8_t base = (uint8_t)(20u + ((r + frame_idx * 9u) % 200u));
		for (uint32_t c = 0; c < w; c++) {
			row[c] = (uint8_t)(16u + (((c >> 2) + base) % 219u));
		}
	}
	for (uint32_t r = 0; r < h / 2u; r++) {
		uint8_t *row = uv + (size_t)r * uv_stride;
		uint8_t cb = (uint8_t)(64u + ((r + frame_idx * 5u) % 128u));
		uint8_t cr = (uint8_t)(192u - ((r + frame_idx * 3u) % 128u));
		for (uint32_t c = 0; c < w; c += 2u) {
			row[c] = cb;
			row[c + 1u] = cr;
		}
	}
}

static void
fill_p010_pattern(uint16_t *y, size_t y_stride_bytes, uint16_t *uv, size_t uv_stride_bytes,
    uint32_t w, uint32_t h, uint32_t frame_idx)
{
	size_t y_stride = y_stride_bytes / sizeof(uint16_t);
	size_t uv_stride = uv_stride_bytes / sizeof(uint16_t);
	for (uint32_t r = 0; r < h; r++) {
		uint16_t *row = y + (size_t)r * y_stride;
		uint32_t base = 64u + ((r * 2u + frame_idx * 19u) % 840u);
		for (uint32_t c = 0; c < w; c++) {
			uint32_t y10 = 64u + (((c >> 1) + base) % 876u);
			row[c] = (uint16_t)(y10 << 6);
		}
	}
	for (uint32_t r = 0; r < h / 2u; r++) {
		uint16_t *row = uv + (size_t)r * uv_stride;
		uint32_t cb10 = 256u + ((r * 3u + frame_idx * 11u) % 512u);
		uint32_t cr10 = 768u - ((r * 5u + frame_idx * 13u) % 512u);
		uint16_t cb16 = (uint16_t)(cb10 << 6);
		uint16_t cr16 = (uint16_t)(cr10 << 6);
		for (uint32_t c = 0; c < w; c += 2u) {
			row[c] = cb16;
			row[c + 1u] = cr16;
		}
	}
}

static uint64_t
hash_nv12_planes(const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    uint32_t w, uint32_t h, uint8_t *min_y_out, uint8_t *max_y_out)
{
	uint64_t hash = 1469598103934665603ULL;
	uint8_t lo = 255u, hi = 0u;
	uint32_t step_r = h > 1080u ? 8u : 4u;
	uint32_t step_c = w > 1920u ? 8u : 4u;
	for (uint32_t r = 0; r < h; r += step_r) {
		const uint8_t *row = y + (size_t)r * y_stride;
		for (uint32_t c = 0; c < w; c += step_c) {
			uint8_t v = row[c];
			if (v < lo) lo = v;
			if (v > hi) hi = v;
			hash = (hash ^ v) * 1099511628211ULL;
		}
	}
	for (uint32_t r = 0; r < h / 2u; r += step_r) {
		const uint8_t *row = uv + (size_t)r * uv_stride;
		for (uint32_t c = 0; c < w; c += step_c * 2u) {
			hash = (hash ^ row[c]) * 1099511628211ULL;
			hash = (hash ^ row[c + 1u]) * 1099511628211ULL;
		}
	}
	*min_y_out = lo;
	*max_y_out = hi;
	return hash;
}

static uint64_t
hash_p010_planes(const uint16_t *y, size_t y_stride_bytes, const uint16_t *uv, size_t uv_stride_bytes,
    uint32_t w, uint32_t h, uint16_t *min_y_out, uint16_t *max_y_out)
{
	uint64_t hash = 1469598103934665603ULL;
	uint16_t lo = 0xffffu, hi = 0u;
	size_t y_stride = y_stride_bytes / sizeof(uint16_t);
	size_t uv_stride = uv_stride_bytes / sizeof(uint16_t);
	uint32_t step_r = h > 1080u ? 8u : 4u;
	uint32_t step_c = w > 1920u ? 8u : 4u;
	for (uint32_t r = 0; r < h; r += step_r) {
		const uint16_t *row = y + (size_t)r * y_stride;
		for (uint32_t c = 0; c < w; c += step_c) {
			uint16_t v = (uint16_t)(row[c] >> 6);
			if (v < lo) lo = v;
			if (v > hi) hi = v;
			hash = (hash ^ (v & 0xffu)) * 1099511628211ULL;
			hash = (hash ^ (v >> 8)) * 1099511628211ULL;
		}
	}
	for (uint32_t r = 0; r < h / 2u; r += step_r) {
		const uint16_t *row = uv + (size_t)r * uv_stride;
		for (uint32_t c = 0; c < w; c += step_c * 2u) {
			uint16_t cb = (uint16_t)(row[c] >> 6);
			uint16_t cr = (uint16_t)(row[c + 1u] >> 6);
			hash = (hash ^ (cb & 0xffu)) * 1099511628211ULL;
			hash = (hash ^ (cr & 0xffu)) * 1099511628211ULL;
		}
	}
	*min_y_out = lo;
	*max_y_out = hi;
	return hash;
}

/* ---- Phase 0: System-Wide Native VideoToolbox Auto-Load Check -------------------------------- */

static int
run_autoload_check(bool allow_direct_fallback)
{
	Boolean h264_hw = VTIsHardwareDecodeSupported(kCMVideoCodecType_H264);
	Boolean hevc_hw = VTIsHardwareDecodeSupported(kCMVideoCodecType_HEVC);
	struct stat av1_st;
	bool av1_stat_ok = (stat("/System/Library/VideoDecoders/AV1SW.metallib", &av1_st) == 0 &&
	    av1_st.st_size > 0);
	bool dir_has_h8 = false;
	bool dir_has_av1 = false;
	DIR *vd = opendir("/System/Library/VideoDecoders");
	if (vd != NULL) {
		struct dirent *de;
		while ((de = readdir(vd)) != NULL) {
			if (strcmp(de->d_name, "H8.videodecoder") == 0) {
				dir_has_h8 = true;
			} else if (strcmp(de->d_name, "AV1SW.metallib") == 0) {
				dir_has_av1 = true;
			}
		}
		closedir(vd);
	}
	bool union_ok = (!av1_stat_ok || (dir_has_h8 && dir_has_av1));
	bool ok = (h264_hw && hevc_hw && union_ok);
	printf("%s [autoload]: VTIsHardwareDecodeSupported(avc1=%d hvc1=%d) union(H8=%d AV1SW_stat=%d/%lldB AV1SW_dir=%d)\n",
	    ok ? "PASS" : (allow_direct_fallback ? "WARN" : "FAIL"),
	    h264_hw ? 1 : 0, hevc_hw ? 1 : 0,
	    dir_has_h8 ? 1 : 0, av1_stat_ok ? 1 : 0,
	    av1_stat_ok ? (long long)av1_st.st_size : 0LL,
	    dir_has_av1 ? 1 : 0);
	if (!ok && allow_direct_fallback) {
		void *h = dlopen("/redwood/lib/libredwood-vt.dylib", RTLD_LOCAL);
		if (h != NULL) {
			void (*reg_dec)(void) = (void (*)(void))dlsym(h, "H8Register");
			void (*reg_enc)(void) = (void (*)(void))dlsym(h, "HEVCH9EncoderRegister");
			if (reg_dec != NULL) reg_dec();
			if (reg_enc != NULL) reg_enc();
			h264_hw = VTIsHardwareDecodeSupported(kCMVideoCodecType_H264);
			hevc_hw = VTIsHardwareDecodeSupported(kCMVideoCodecType_HEVC);
			ok = (h264_hw && hevc_hw);
			printf("%s [direct-dlopen]: fallback libredwood-vt.dylib avc1=%d hvc1=%d\n",
			    ok ? "PASS" : "FAIL", h264_hw ? 1 : 0, hevc_hw ? 1 : 0);
		} else {
			printf("FAIL [direct-dlopen]: dlopen(/redwood/lib/libredwood-vt.dylib) failed: %s\n",
			    dlerror());
		}
	}
	return ok ? 0 : 1;
}

/* ---- Phase 1: Direct /dev/redwood-iris Encode -> Decode Round-Trip --------------------------- */

enum iris_test_hdr_mode {
	IRIS_TEST_SDR_709 = 0,
	IRIS_TEST_HDR10_PQ = 1,
	IRIS_TEST_BT2020_HLG = 2,
};

static int
run_ioctl_roundtrip(int fd, const char *label, uint32_t codec, uint32_t w, uint32_t h,
    uint32_t nframes, enum iris_test_hdr_mode hdr_mode)
{
	bool is_10bit = (hdr_mode != IRIS_TEST_SDR_709);
	struct iris_session_params esp, dsp;
	memset(&esp, 0, sizeof(esp));
	esp.codec_type = codec;
	esp.width = w;
	esp.height = h;
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.fps = 30u;
	esp.bitrate_bps = (w >= 3840u) ? (is_10bit ? 40000000u : 28000000u) :
	    (w >= 1920u ? (is_10bit ? 17500000u : 10000000u) : 4000000u);
	esp.gop_frames = 30u;
	esp.rc_mode = IRIS_RC_MODE_VBR;
	if (is_10bit) {
		uint32_t cs = (hdr_mode == IRIS_TEST_BT2020_HLG) ?
		    IRIS_COLOR_SPACE_BT2020_HLG : IRIS_COLOR_SPACE_BT2020_PQ;
		esp.color_full_range = IRIS_COLOR_PACK(0u, cs, 1u);
		esp.profile = IRIS_HEVC_PROFILE_MAIN10;
	}

	if (ioctl(fd, IRIS_IOC_OPEN_SESSION, &esp) != 0) {
		printf("FAIL [ioctl %s]: enc OPEN_SESSION errno=%d\n", label, errno);
		return 1;
	}

	memset(&dsp, 0, sizeof(dsp));
	dsp.codec_type = codec;
	dsp.width = w;
	dsp.height = h;
	dsp.domain = IRIS_DOMAIN_DECODER;
	dsp.fps = 30u;
	if (is_10bit) {
		dsp.color_full_range = esp.color_full_range;
		dsp.profile = IRIS_HEVC_PROFILE_MAIN10;
	}
	if (ioctl(fd, IRIS_IOC_OPEN_SESSION, &dsp) != 0) {
		printf("FAIL [ioctl %s]: dec OPEN_SESSION errno=%d\n", label, errno);
		uint32_t esid = esp.session_id;
		(void)ioctl(fd, IRIS_IOC_CLOSE_SESSION, &esid);
		return 1;
	}

	uint32_t stride = is_10bit ? ((w * 2u + 255u) & ~255u) : ((w + 127u) & ~127u);
	size_t bs_cap = (w >= 3840u) ? (4u * 1024u * 1024u) : (1024u * 1024u);
	uint8_t *in_y = (uint8_t *)calloc((size_t)stride * h, 1u);
	uint8_t *in_uv = (uint8_t *)calloc((size_t)stride * (h / 2u), 1u);
	uint8_t *out_y = (uint8_t *)calloc((size_t)stride * h, 1u);
	uint8_t *out_uv = (uint8_t *)calloc((size_t)stride * (h / 2u), 1u);
	uint8_t *bs = (uint8_t *)malloc(bs_cap);
	if (!in_y || !in_uv || !out_y || !out_uv || !bs) {
		printf("FAIL [ioctl %s]: OOM\n", label);
		free(in_y); free(in_uv); free(out_y); free(out_uv); free(bs);
		uint32_t s1 = dsp.session_id, s2 = esp.session_id;
		(void)ioctl(fd, IRIS_IOC_CLOSE_SESSION, &s1);
		(void)ioctl(fd, IRIS_IOC_CLOSE_SESSION, &s2);
		return 1;
	}

	uint32_t encoded = 0, decoded = 0;
	uint64_t dec_us = 0;
	uint64_t last_hash = 0;
	bool ok = true;

	for (uint32_t f = 0; f < nframes; f++) {
		if (is_10bit) {
			fill_p010_pattern((uint16_t *)in_y, stride, (uint16_t *)in_uv, stride, w, h, f);
		} else {
			fill_nv12_pattern(in_y, stride, in_uv, stride, w, h, f);
		}
		struct iris_encode_frame ereq;
		memset(&ereq, 0, sizeof(ereq));
		ereq.session_id = esp.session_id;
		ereq.flags = (f == 0) ? IRIS_ENC_FLAG_FORCE_KEYFRAME : 0u;
		ereq.in_user_y = (uint64_t)(uintptr_t)in_y;
		ereq.in_user_uv = (uint64_t)(uintptr_t)in_uv;
		ereq.in_y_stride = stride;
		ereq.in_uv_stride = stride;
		ereq.in_tag = (uint64_t)(f + 1u);
		ereq.out_user_addr = (uint64_t)(uintptr_t)bs;
		ereq.out_capacity = (uint32_t)bs_cap;

		if (ioctl(fd, IRIS_IOC_ENCODE_FRAME, &ereq) != 0) {
			printf("FAIL [ioctl %s]: encode f=%u errno=%d\n", label, f, errno);
			ok = false;
			break;
		}
		if ((ereq.flags & IRIS_ENC_OUT_ENCODED) == 0 || ereq.out_len == 0) {
			continue;
		}
		encoded++;

		struct iris_decode_frame dreq;
		memset(&dreq, 0, sizeof(dreq));
		dreq.session_id = dsp.session_id;
		dreq.input_user_addr = (uint64_t)(uintptr_t)bs;
		dreq.input_len = ereq.out_len;
		dreq.in_tag = ereq.out_tag ? ereq.out_tag : (uint64_t)(f + 1u);
		dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
		dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
		dreq.out_stride = stride;

		uint64_t dt0 = now_us();
		if (ioctl(fd, IRIS_IOC_DECODE_FRAME, &dreq) != 0) {
			printf("FAIL [ioctl %s]: decode f=%u bytes=%u errno=%d\n", label, f, ereq.out_len, errno);
			ok = false;
			break;
		}
		dec_us += now_us() - dt0;
		if ((dreq.flags & IRIS_FRAME_DECODED) != 0) {
			if (is_10bit) {
				uint16_t lo = 0, hi = 0;
				last_hash = hash_p010_planes((const uint16_t *)out_y, stride,
				    (const uint16_t *)out_uv, stride, w, h, &lo, &hi);
				if (lo >= hi) {
					printf("FAIL [ioctl %s]: flat P010 frame f=%u lo=%u hi=%u\n", label, f, lo, hi);
					ok = false;
					break;
				}
			} else {
				uint8_t lo = 0, hi = 0;
				last_hash = hash_nv12_planes(out_y, stride, out_uv, stride, w, h, &lo, &hi);
				if (lo >= hi) {
					printf("FAIL [ioctl %s]: flat NV12 frame f=%u lo=%u hi=%u\n", label, f, lo, hi);
					ok = false;
					break;
				}
			}
			decoded++;
		}
	}

	/* Drain any pipeline-buffered Stage-2 encoder frames (e.g. 4K VBR holding 1 frame) */
	for (uint32_t estep = 0; ok && encoded < nframes && estep < 8u; estep++) {
		struct iris_encode_frame ereq;
		memset(&ereq, 0, sizeof(ereq));
		ereq.session_id = esp.session_id;
		ereq.flags = IRIS_ENC_FLAG_DRAIN;
		ereq.out_user_addr = (uint64_t)(uintptr_t)bs;
		ereq.out_capacity = (uint32_t)bs_cap;
		if (ioctl(fd, IRIS_IOC_ENCODE_FRAME, &ereq) != 0) {
			printf("FAIL [ioctl %s]: enc drain step=%u errno=%d\n", label, estep, errno);
			ok = false;
			break;
		}
		if ((ereq.flags & IRIS_ENC_OUT_ENCODED) != 0 && ereq.out_len > 0) {
			encoded++;
			struct iris_decode_frame dreq;
			memset(&dreq, 0, sizeof(dreq));
			dreq.session_id = dsp.session_id;
			dreq.input_user_addr = (uint64_t)(uintptr_t)bs;
			dreq.input_len = ereq.out_len;
			dreq.in_tag = ereq.out_tag ? ereq.out_tag : (uint64_t)(nframes + estep + 1u);
			dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
			dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
			dreq.out_stride = stride;
			uint64_t dt0 = now_us();
			if (ioctl(fd, IRIS_IOC_DECODE_FRAME, &dreq) != 0) {
				printf("FAIL [ioctl %s]: decode drain step=%u bytes=%u errno=%d\n",
				    label, estep, ereq.out_len, errno);
				ok = false;
				break;
			}
			dec_us += now_us() - dt0;
			if ((dreq.flags & IRIS_FRAME_DECODED) != 0) {
				if (is_10bit) {
					uint16_t lo = 0, hi = 0;
					last_hash = hash_p010_planes((const uint16_t *)out_y, stride,
					    (const uint16_t *)out_uv, stride, w, h, &lo, &hi);
					if (lo >= hi) {
						ok = false;
						break;
					}
				} else {
					uint8_t lo = 0, hi = 0;
					last_hash = hash_nv12_planes(out_y, stride, out_uv, stride, w, h, &lo, &hi);
					if (lo >= hi) {
						ok = false;
						break;
					}
				}
				decoded++;
			}
		}
		if ((ereq.flags & IRIS_ENC_OUT_EOS) != 0) {
			break;
		}
	}

	/* Drain delayed decoder frames */
	for (uint32_t step = 0; ok && step < 16u; step++) {
		struct iris_decode_frame dreq;
		memset(&dreq, 0, sizeof(dreq));
		dreq.session_id = dsp.session_id;
		dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
		dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
		dreq.out_stride = stride;
		dreq.flags = IRIS_FRAME_DRAIN;
		uint64_t dt0 = now_us();
		if (ioctl(fd, IRIS_IOC_DECODE_FRAME, &dreq) != 0) {
			printf("FAIL [ioctl %s]: drain step=%u errno=%d\n", label, step, errno);
			ok = false;
			break;
		}
		dec_us += now_us() - dt0;
		if ((dreq.flags & IRIS_FRAME_DECODED) != 0) {
			if (is_10bit) {
				uint16_t lo = 0, hi = 0;
				last_hash = hash_p010_planes((const uint16_t *)out_y, stride,
				    (const uint16_t *)out_uv, stride, w, h, &lo, &hi);
				if (lo >= hi) {
					ok = false;
					break;
				}
			} else {
				uint8_t lo = 0, hi = 0;
				last_hash = hash_nv12_planes(out_y, stride, out_uv, stride, w, h, &lo, &hi);
				if (lo >= hi) {
					ok = false;
					break;
				}
			}
			decoded++;
		} else {
			break;
		}
	}

	uint32_t dsid = dsp.session_id, esid = esp.session_id;
	(void)ioctl(fd, IRIS_IOC_CLOSE_SESSION, &dsid);
	(void)ioctl(fd, IRIS_IOC_CLOSE_SESSION, &esid);
	free(in_y); free(in_uv); free(out_y); free(out_uv); free(bs);

	if (!ok || encoded != nframes || decoded != nframes) {
		printf("FAIL [ioctl %s]: enc=%u/%u dec=%u/%u\n", label, encoded, nframes, decoded, nframes);
		return 1;
	}
	printf("PASS [ioctl %s]: %ux%u %s enc=%u dec=%u avg=%.2f ms/f hash=%016" PRIx64 "\n",
	    label, w, h, is_10bit ? "P010" : "NV12", encoded, decoded,
	    (double)dec_us / (double)decoded / 1000.0, last_hash);
	return 0;
}

/* ---- Phase 2: VideoToolbox Compression -> Decompression Round-Trip --------------------------- */

#define VT_TEST_MAX_SAMPLES 64u

struct vt_enc_collector {
	CMSampleBufferRef samples[VT_TEST_MAX_SAMPLES];
	uint32_t count;
	uint32_t errors;
	uint32_t pts_errors;
	uint32_t dts_errors;
	bool     have_pts;
	CMTime   last_pts;
	bool     have_err;
	OSStatus first_err_status;
	uint32_t first_err_frame;
	VTEncodeInfoFlags first_err_flags;
};

static void
vt_enc_cb(void *refcon, void *src_refcon, OSStatus status, VTEncodeInfoFlags flags,
    CMSampleBufferRef sample_buf)
{
	struct vt_enc_collector *c = (struct vt_enc_collector *)refcon;
	if (status != noErr || sample_buf == NULL) {
		if (!c->have_err) {
			c->have_err = true;
			c->first_err_status = status;
			c->first_err_frame = (uint32_t)(uintptr_t)src_refcon;
			c->first_err_flags = flags;
		}
		c->errors++;
		return;
	}
	CMTime pts = CMSampleBufferGetPresentationTimeStamp(sample_buf);
	CMTime dts = CMSampleBufferGetDecodeTimeStamp(sample_buf);
	if (CMTIME_IS_NUMERIC(pts)) {
		if (c->have_pts && CMTimeCompare(pts, c->last_pts) <= 0) {
			c->pts_errors++;
		}
		c->last_pts = pts;
		c->have_pts = true;
		if (CMTIME_IS_NUMERIC(dts) && CMTimeCompare(dts, pts) > 0) {
			c->dts_errors++;
		}
	}
	if (c->count < VT_TEST_MAX_SAMPLES) {
		CFRetain(sample_buf);
		c->samples[c->count++] = sample_buf;
	}
}

struct vt_dec_collector {
	pthread_mutex_t lock;
	uint32_t callbacks;
	uint32_t decoded;
	uint32_t errors;
	uint32_t dropped;
	uint32_t flat_frames;
	uint32_t pts_errors;
	bool     have_pts;
	CMTime   last_pts;
	enum iris_test_hdr_mode hdr_mode;
	bool     pixbuf_hdr_ok;
	uint32_t hdr_checked;
	uint64_t last_hash;
	OSType last_fmt;
	size_t last_w;
	size_t last_h;
	size_t last_y_stride;
	size_t last_uv_stride;
};

static bool
cf_val_eq_str(CFTypeRef val, CFStringRef expected)
{
	return val != NULL && CFGetTypeID(val) == CFStringGetTypeID() && CFEqual(val, expected);
}

static bool
check_pixbuf_hdr_attachments(CVPixelBufferRef pb, enum iris_test_hdr_mode hdr_mode)
{
	if (hdr_mode == IRIS_TEST_SDR_709) {
		return true;
	}
	bool ok = false;
	CFTypeRef cp = CVBufferCopyAttachment(pb, CFSTR("CVImageBufferColorPrimaries"), NULL);
	CFTypeRef tf = CVBufferCopyAttachment(pb, CFSTR("CVImageBufferTransferFunction"), NULL);
	CFTypeRef ym = CVBufferCopyAttachment(pb, CFSTR("CVImageBufferYCbCrMatrix"), NULL);
	CFTypeRef mdcv = NULL;
	CFTypeRef clli = NULL;

	if (!cf_val_eq_str(cp, CFSTR("ITU_R_2020")) || !cf_val_eq_str(ym, CFSTR("ITU_R_2020"))) {
		goto out;
	}
	if (hdr_mode == IRIS_TEST_HDR10_PQ) {
		if (!cf_val_eq_str(tf, CFSTR("SMPTE_ST_2084_PQ"))) {
			goto out;
		}
		mdcv = CVBufferCopyAttachment(pb, CFSTR("MasteringDisplayColorVolume"), NULL);
		clli = CVBufferCopyAttachment(pb, CFSTR("ContentLightLevelInfo"), NULL);
		if (mdcv == NULL || CFGetTypeID(mdcv) != CFDataGetTypeID() ||
		    CFDataGetLength((CFDataRef)mdcv) != 24) {
			goto out;
		}
		if (clli == NULL || CFGetTypeID(clli) != CFDataGetTypeID() ||
		    CFDataGetLength((CFDataRef)clli) != 4) {
			goto out;
		}
		ok = true;
	} else {
		ok = cf_val_eq_str(tf, CFSTR("ITU_R_2100_HLG"));
	}
out:
	if (clli != NULL) CFRelease(clli);
	if (mdcv != NULL) CFRelease(mdcv);
	if (ym != NULL) CFRelease(ym);
	if (tf != NULL) CFRelease(tf);
	if (cp != NULL) CFRelease(cp);
	return ok;
}

static bool
check_format_hdr_extensions(CMVideoFormatDescriptionRef fmt, enum iris_test_hdr_mode hdr_mode)
{
	if (hdr_mode == IRIS_TEST_SDR_709) {
		return true;
	}
	if (fmt == NULL) {
		return false;
	}
	CFTypeRef cp = CMFormatDescriptionGetExtension(fmt, CFSTR("CVImageBufferColorPrimaries"));
	CFTypeRef tf = CMFormatDescriptionGetExtension(fmt, CFSTR("CVImageBufferTransferFunction"));
	CFTypeRef ym = CMFormatDescriptionGetExtension(fmt, CFSTR("CVImageBufferYCbCrMatrix"));
	if (!cf_val_eq_str(cp, CFSTR("ITU_R_2020")) || !cf_val_eq_str(ym, CFSTR("ITU_R_2020"))) {
		return false;
	}
	if (hdr_mode == IRIS_TEST_HDR10_PQ) {
		if (!cf_val_eq_str(tf, CFSTR("SMPTE_ST_2084_PQ"))) {
			return false;
		}
		CFTypeRef mdcv = CMFormatDescriptionGetExtension(fmt, CFSTR("MasteringDisplayColorVolume"));
		CFTypeRef clli = CMFormatDescriptionGetExtension(fmt, CFSTR("ContentLightLevelInfo"));
		if (mdcv == NULL || CFGetTypeID(mdcv) != CFDataGetTypeID() ||
		    CFDataGetLength((CFDataRef)mdcv) != 24) {
			return false;
		}
		if (clli == NULL || CFGetTypeID(clli) != CFDataGetTypeID() ||
		    CFDataGetLength((CFDataRef)clli) != 4) {
			return false;
		}
		return true;
	}
	return cf_val_eq_str(tf, CFSTR("ITU_R_2100_HLG"));
}

static void
vt_dec_cb(void *refcon, void *src_refcon, OSStatus status, VTDecodeInfoFlags flags,
    CVImageBufferRef image, CMTime pts, CMTime duration)
{
	(void)src_refcon;
	(void)duration;
	struct vt_dec_collector *c = (struct vt_dec_collector *)refcon;
	pthread_mutex_lock(&c->lock);
	c->callbacks++;
	if (status != noErr) c->errors++;
	if ((flags & kVTDecodeInfo_FrameDropped) != 0) c->dropped++;
	if (status == noErr && CMTIME_IS_NUMERIC(pts)) {
		if (c->have_pts && CMTimeCompare(pts, c->last_pts) <= 0) {
			c->pts_errors++;
		}
		c->last_pts = pts;
		c->have_pts = true;
	}
	if (status == noErr && image != NULL) {
		CVPixelBufferRef pb = (CVPixelBufferRef)image;
		c->last_fmt = CVPixelBufferGetPixelFormatType(pb);
		c->last_w = CVPixelBufferGetWidth(pb);
		c->last_h = CVPixelBufferGetHeight(pb);
		c->hdr_checked++;
		if (!check_pixbuf_hdr_attachments(pb, c->hdr_mode)) {
			c->pixbuf_hdr_ok = false;
		}
		bool p010 = (c->last_fmt == PIXFMT_P010_VIDEO || c->last_fmt == PIXFMT_P010_FULL);
		if (CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			const uint8_t *y = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
			const uint8_t *uv = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1);
			size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
			size_t uvs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
			c->last_y_stride = ys;
			c->last_uv_stride = uvs;
			size_t min_row = p010 ? (c->last_w * 2u) : c->last_w;
			bool stride_ok = (ys >= min_row && uvs >= min_row &&
			    (!p010 || ((ys & 1u) == 0u && (uvs & 1u) == 0u)));
			if (y != NULL && uv != NULL && y != uv && c->last_w > 0 && c->last_h > 0 && stride_ok) {
				if (p010) {
					uint16_t lo = 0xffffu, hi = 0u;
					c->last_hash = hash_p010_planes((const uint16_t *)y, ys,
					    (const uint16_t *)uv, uvs,
					    (uint32_t)c->last_w, (uint32_t)c->last_h, &lo, &hi);
					if (lo >= hi) c->flat_frames++;
					else c->decoded++;
				} else {
					uint8_t lo = 255u, hi = 0u;
					c->last_hash = hash_nv12_planes(y, ys, uv, uvs,
					    (uint32_t)c->last_w, (uint32_t)c->last_h, &lo, &hi);
					if (lo >= hi) c->flat_frames++;
					else c->decoded++;
				}
			} else {
				c->errors++;
			}
			CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
		} else {
			c->errors++;
		}
	}
	pthread_mutex_unlock(&c->lock);
}

static int
run_vt_roundtrip(const char *label, CMVideoCodecType codec, uint32_t w, uint32_t h,
    uint32_t nframes, enum iris_test_hdr_mode hdr_mode, bool use_software)
{
	bool is_10bit = (hdr_mode != IRIS_TEST_SDR_709);
	struct vt_enc_collector ec;
	memset(&ec, 0, sizeof(ec));

	VTCompressionSessionRef enc = NULL;
	OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, (int32_t)w, (int32_t)h,
	    codec, NULL, NULL, kCFAllocatorDefault, vt_enc_cb, &ec, &enc);
	if (st != noErr || enc == NULL) {
		printf("FAIL [vt %s]: VTCompressionSessionCreate err=%d\n", label, (int)st);
		return 1;
	}
	int enc_hw_used = 0;
	CFTypeRef enc_hw_val = NULL;
	if (VTSessionCopyProperty(enc, CFSTR("UsingHardwareAcceleratedVideoEncoder"),
	    kCFAllocatorDefault, &enc_hw_val) == noErr && enc_hw_val != NULL) {
		if (CFGetTypeID(enc_hw_val) == CFBooleanGetTypeID() &&
		    CFBooleanGetValue((CFBooleanRef)enc_hw_val)) {
			enc_hw_used = 1;
		}
		CFRelease(enc_hw_val);
	}
	CFTypeRef enc_id_val = NULL;
	if (enc_hw_used == 0 &&
	    VTSessionCopyProperty(enc, CFSTR("EncoderID"), kCFAllocatorDefault, &enc_id_val) == noErr &&
	    enc_id_val != NULL) {
		char eid_tmp[96] = "";
		if (CFGetTypeID(enc_id_val) == CFStringGetTypeID() &&
		    CFStringGetCString((CFStringRef)enc_id_val, eid_tmp, sizeof(eid_tmp), kCFStringEncodingUTF8) &&
		    strstr(eid_tmp, "iris") != NULL) {
			enc_hw_used = 1;
		}
		CFRelease(enc_id_val);
	}
	/* SMPTE ST 2086 Display P3 D65 1000-nit mastering display (24B) + CTA 861.3 CLLI (4B) */
	static const uint8_t k_mdcv_24[24] = {
		0x33, 0xC2, 0x86, 0xC4, 0x1D, 0x4C, 0x0B, 0xB8,
		0x84, 0xD0, 0x3E, 0x80, 0x3D, 0x13, 0x40, 0x42,
		0x00, 0x98, 0x96, 0x80, 0x00, 0x00, 0x00, 0x32
	};
	static const uint8_t k_clli_4[4] = { 0x03, 0xE8, 0x01, 0x90 };
	CFDataRef d_mdcv = NULL;
	CFDataRef d_clli = NULL;

	VTSessionSetProperty(enc, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
	VTSessionSetProperty(enc, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
	if (is_10bit) {
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_ProfileLevel, CFSTR("HEVC_Main10_AutoLevel"));
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_ColorPrimaries, CFSTR("ITU_R_2020"));
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_YCbCrMatrix, CFSTR("ITU_R_2020"));
		if ((uint64_t)w * (uint64_t)h >= (3840ULL * 2160ULL)) {
			int32_t br4k10 = 40000000;
			int32_t fps30 = 30;
			CFNumberRef cf_br = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &br4k10);
			CFNumberRef cf_fps = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fps30);
			if (cf_br != NULL) {
				VTSessionSetProperty(enc, kVTCompressionPropertyKey_AverageBitRate, cf_br);
				CFRelease(cf_br);
			}
			if (cf_fps != NULL) {
				VTSessionSetProperty(enc, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps);
				CFRelease(cf_fps);
			}
		}
		if (hdr_mode == IRIS_TEST_BT2020_HLG) {
			VTSessionSetProperty(enc, kVTCompressionPropertyKey_TransferFunction, CFSTR("ITU_R_2100_HLG"));
		} else {
			d_mdcv = CFDataCreate(kCFAllocatorDefault, k_mdcv_24, sizeof(k_mdcv_24));
			d_clli = CFDataCreate(kCFAllocatorDefault, k_clli_4, sizeof(k_clli_4));
			VTSessionSetProperty(enc, kVTCompressionPropertyKey_TransferFunction, CFSTR("SMPTE_ST_2084_PQ"));
			if (d_mdcv != NULL) {
				VTSessionSetProperty(enc, CFSTR("MasteringDisplayColorVolume"), d_mdcv);
			}
			if (d_clli != NULL) {
				VTSessionSetProperty(enc, CFSTR("ContentLightLevelInfo"), d_clli);
			}
		}
	}
	VTCompressionSessionPrepareToEncodeFrames(enc);

	/*
	 * Create IOSurface-backed CVPixelBuffers with explicit colorimetry attachments:
	 * on iOS 26.6.2 (23G90), VideoToolbox enables VTHDRImageStatisticsGenerationSession
	 * for HEVC Main10 HLG (HDRMetadataInsertionMode=Auto) and fails frame 0 with
	 * kVTParameterErr (-12902) before invoking the codec plugin if IOSurface or
	 * CVImageBufferTransferFunction is absent on the input CVPixelBuffer.
	 */
	int32_t align_bytes = is_10bit ? 256 : 128;
	CFNumberRef cf_align = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &align_bytes);
	CFDictionaryRef iosurf_empty = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	const void *pb_k[2];
	const void *pb_v[2];
	CFIndex pb_cnt = 0;
	if (iosurf_empty != NULL) {
		pb_k[pb_cnt] = kCVPixelBufferIOSurfacePropertiesKey;
		pb_v[pb_cnt++] = iosurf_empty;
	}
	if (cf_align != NULL) {
		pb_k[pb_cnt] = kCVPixelBufferBytesPerRowAlignmentKey;
		pb_v[pb_cnt++] = cf_align;
	}
	CFDictionaryRef pb_attrs = (pb_cnt > 0) ?
	    CFDictionaryCreate(kCFAllocatorDefault, pb_k, pb_v, pb_cnt,
	        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) : NULL;

	OSType in_fmt = is_10bit ? PIXFMT_P010_VIDEO : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
	for (uint32_t f = 0; f < nframes; f++) {
		CVPixelBufferRef pb = NULL;
		CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, w, h, in_fmt, pb_attrs, &pb);
		if (cvr != kCVReturnSuccess || pb == NULL) {
			printf("FAIL [vt %s]: CVPixelBufferCreate(0x%08x) err=%d\n", label, (unsigned)in_fmt, (int)cvr);
			if (pb_attrs != NULL) CFRelease(pb_attrs);
			if (iosurf_empty != NULL) CFRelease(iosurf_empty);
			if (cf_align != NULL) CFRelease(cf_align);
			if (d_mdcv != NULL) CFRelease(d_mdcv);
			if (d_clli != NULL) CFRelease(d_clli);
			VTCompressionSessionInvalidate(enc);
			CFRelease(enc);
			return 1;
		}
		if (is_10bit) {
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"),
			    kCVAttachmentMode_ShouldPropagate);
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"),
			    kCVAttachmentMode_ShouldPropagate);
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferTransferFunction"),
			    hdr_mode == IRIS_TEST_BT2020_HLG ? CFSTR("ITU_R_2100_HLG") : CFSTR("SMPTE_ST_2084_PQ"),
			    kCVAttachmentMode_ShouldPropagate);
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferChromaLocationTopField"), CFSTR("Left"),
			    kCVAttachmentMode_ShouldPropagate);
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferChromaLocationBottomField"), CFSTR("Left"),
			    kCVAttachmentMode_ShouldPropagate);
			if (hdr_mode == IRIS_TEST_HDR10_PQ) {
				if (d_mdcv != NULL) {
					CVBufferSetAttachment(pb, CFSTR("MasteringDisplayColorVolume"), d_mdcv,
					    kCVAttachmentMode_ShouldPropagate);
				}
				if (d_clli != NULL) {
					CVBufferSetAttachment(pb, CFSTR("ContentLightLevelInfo"), d_clli,
					    kCVAttachmentMode_ShouldPropagate);
				}
			}
		} else {
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_709_2"),
			    kCVAttachmentMode_ShouldPropagate);
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_709_2"),
			    kCVAttachmentMode_ShouldPropagate);
			CVBufferSetAttachment(pb, CFSTR("CVImageBufferTransferFunction"), CFSTR("ITU_R_709_2"),
			    kCVAttachmentMode_ShouldPropagate);
		}
		CVPixelBufferLockBaseAddress(pb, 0);
		if (is_10bit) {
			fill_p010_pattern(
			    (uint16_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0),
			    CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
			    (uint16_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1),
			    CVPixelBufferGetBytesPerRowOfPlane(pb, 1),
			    w, h, f);
		} else {
			fill_nv12_pattern(
			    (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0),
			    CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
			    (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1),
			    CVPixelBufferGetBytesPerRowOfPlane(pb, 1),
			    w, h, f);
		}
		CVPixelBufferUnlockBaseAddress(pb, 0);
		CMTime pts = CMTimeMake((int64_t)f, 30);
		CMTime dur = CMTimeMake(1, 30);
		st = VTCompressionSessionEncodeFrame(enc, pb, pts, dur, NULL, (void *)(uintptr_t)f, NULL);
		CFRelease(pb);
		if (st != noErr) {
			printf("FAIL [vt %s]: encode f=%u err=%d\n", label, f, (int)st);
			break;
		}
	}
	if (pb_attrs != NULL) CFRelease(pb_attrs);
	if (iosurf_empty != NULL) CFRelease(iosurf_empty);
	if (cf_align != NULL) CFRelease(cf_align);
	if (d_mdcv != NULL) CFRelease(d_mdcv);
	if (d_clli != NULL) CFRelease(d_clli);
	VTCompressionSessionCompleteFrames(enc, kCMTimeInvalid);
	VTCompressionSessionInvalidate(enc);
	CFRelease(enc);

	if (ec.count != nframes || ec.errors != 0) {
		printf("FAIL [vt %s]: enc collected=%u/%u errors=%u first_err=%d f=%u flags=0x%x\n",
		    label, ec.count, nframes, ec.errors,
		    (int)ec.first_err_status, ec.first_err_frame, (unsigned)ec.first_err_flags);
		for (uint32_t i = 0; i < ec.count; i++) CFRelease(ec.samples[i]);
		return 1;
	}

	CMVideoFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(ec.samples[0]);
	bool fmt_hdr_ok = check_format_hdr_extensions(fmt, hdr_mode);
	const void *skeys[2] = {
		CFSTR("EnableHardwareAcceleratedVideoDecoder"),
		CFSTR("RequireHardwareAcceleratedVideoDecoder"),
	};
	const void *svals[2] = {
		use_software ? kCFBooleanFalse : kCFBooleanTrue,
		use_software ? kCFBooleanFalse : kCFBooleanTrue,
	};
	CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, skeys, svals, 2,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

	struct vt_dec_collector dc;
	memset(&dc, 0, sizeof(dc));
	dc.hdr_mode = hdr_mode;
	dc.pixbuf_hdr_ok = true;
	pthread_mutex_init(&dc.lock, NULL);

	VTDecompressionOutputCallbackRecord cbrec = { vt_dec_cb, &dc };
	VTDecompressionSessionRef dec = NULL;
	st = VTDecompressionSessionCreate(kCFAllocatorDefault, fmt, spec, NULL, &cbrec, &dec);
	if (spec != NULL) CFRelease(spec);
	if (st != noErr || dec == NULL) {
		printf("FAIL [vt %s]: VTDecompressionSessionCreate err=%d (sw=%d)\n",
		    label, (int)st, use_software ? 1 : 0);
		for (uint32_t i = 0; i < ec.count; i++) CFRelease(ec.samples[i]);
		pthread_mutex_destroy(&dc.lock);
		return 1;
	}

	int hw_used = -1;
	CFTypeRef hw_val = NULL;
	if (VTSessionCopyProperty(dec, CFSTR("UsingHardwareAcceleratedVideoDecoder"),
	    kCFAllocatorDefault, &hw_val) == noErr && hw_val != NULL) {
		if (CFGetTypeID(hw_val) == CFBooleanGetTypeID()) {
			hw_used = CFBooleanGetValue((CFBooleanRef)hw_val) ? 1 : 0;
		}
		CFRelease(hw_val);
	}
	char did_buf[96] = "<none>";
	CFTypeRef did_val = NULL;
	if (VTSessionCopyProperty(dec, CFSTR("DecoderID"), kCFAllocatorDefault, &did_val) == noErr &&
	    did_val != NULL) {
		if (CFGetTypeID(did_val) == CFStringGetTypeID()) {
			(void)CFStringGetCString((CFStringRef)did_val, did_buf, sizeof(did_buf), kCFStringEncodingUTF8);
		}
		CFRelease(did_val);
	}

	uint64_t t0 = now_us();
	for (uint32_t i = 0; i < ec.count; i++) {
		VTDecodeInfoFlags iflags = 0;
		st = VTDecompressionSessionDecodeFrame(dec, ec.samples[i],
		    kVTDecodeFrame_EnableAsynchronousDecompression, (void *)(uintptr_t)(i + 1u), &iflags);
		if (st != noErr) {
			printf("FAIL [vt %s]: DecodeFrame i=%u err=%d\n", label, i, (int)st);
			dc.errors++;
			break;
		}
	}
	OSStatus wait_st = VTDecompressionSessionWaitForAsynchronousFrames(dec);
	uint64_t elapsed_us = now_us() - t0;

	VTDecompressionSessionInvalidate(dec);
	CFRelease(dec);
	for (uint32_t i = 0; i < ec.count; i++) CFRelease(ec.samples[i]);
	pthread_mutex_destroy(&dc.lock);

	bool fmt_ok = is_10bit ?
	    (dc.last_fmt == PIXFMT_P010_VIDEO || dc.last_fmt == PIXFMT_P010_FULL) :
	    (dc.last_fmt != 0);
	bool hdr_ok = fmt_hdr_ok && (use_software ? true : (dc.hdr_checked == dc.decoded && dc.decoded > 0u && dc.pixbuf_hdr_ok));
	uint32_t pts_err = ec.pts_errors + dc.pts_errors;
	bool pass = (wait_st == noErr) && (dc.errors == 0) && (dc.dropped == 0) &&
	    (dc.flat_frames == 0) && (dc.decoded == ec.count) && fmt_ok && hdr_ok &&
	    (pts_err == 0) && (ec.dts_errors == 0) &&
	    (use_software ? (hw_used != 1) : (hw_used == 1 && enc_hw_used == 1));
	double ms_per_frame = dc.decoded > 0 ? ((double)elapsed_us / (double)dc.decoded / 1000.0) : 0.0;
	printf("%s [vt %s]: %zux%zu fmt=0x%08x hw=%d enc_hw=%d hdr_ok=%d pts_err=%u dts_err=%u id=%s in=%u out=%u err=%u drop=%u flat=%u avg=%.2f ms/f (%.1f fps) hash=%016" PRIx64 " strides=%zu/%zu\n",
	    pass ? "PASS" : "FAIL", label, dc.last_w, dc.last_h, (unsigned)dc.last_fmt, hw_used, enc_hw_used,
	    hdr_ok ? 1 : 0, pts_err, ec.dts_errors, did_buf,
	    ec.count, dc.decoded, dc.errors, dc.dropped, dc.flat_frames,
	    ms_per_frame, ms_per_frame > 0.0 ? (1000.0 / ms_per_frame) : 0.0, dc.last_hash,
	    dc.last_y_stride, dc.last_uv_stride);
	return pass ? 0 : 1;
}

/* ---- Phase 3: Abnormal Exit Reclaim Check (fork + _exit -> dma_live=0 & rpmh_active=0) ------- */

static int
run_abnormal_reclaim_check(void)
{
	pid_t pid = fork();
	if (pid < 0) {
		printf("FAIL [reclaim crash-exit]: fork failed errno=%d\n", errno);
		return 1;
	}
	if (pid == 0) {
		int cfd = open("/dev/redwood-iris", O_RDWR | O_CLOEXEC);
		if (cfd < 0) {
			_exit(11);
		}
		struct iris_session_params sp;
		memset(&sp, 0, sizeof(sp));
		sp.codec_type = IRIS_CODEC_HEVC;
		sp.width = 1280u;
		sp.height = 720u;
		sp.domain = IRIS_DOMAIN_ENCODER;
		sp.fps = 30u;
		sp.bitrate_bps = 4000000u;
		sp.gop_frames = 30u;
		sp.rc_mode = IRIS_RC_MODE_VBR;
		if (ioctl(cfd, IRIS_IOC_OPEN_SESSION, &sp) != 0) {
			_exit(12);
		}
		struct iris_session_params dsp;
		memset(&dsp, 0, sizeof(dsp));
		dsp.codec_type = IRIS_CODEC_HEVC;
		dsp.width = 1280u;
		dsp.height = 720u;
		dsp.domain = IRIS_DOMAIN_DECODER;
		if (ioctl(cfd, IRIS_IOC_OPEN_SESSION, &dsp) != 0) {
			_exit(13);
		}
		/* Intentionally skip CLOSE_SESSION and close(fd): kernel iris_dev_close() must reclaim. */
		_exit(0);
	}
	int wstatus = 0;
	while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
	}
	bool child_ok = WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
	struct iris_diag_snap snap;
	bool diag_ok = read_iris_diag(&snap);
	bool clean = child_ok && diag_ok && snap.active == 0u && snap.rpmh_active == 0u &&
	    snap.dma_live == 0u && (!snap.has_mc0_kbps || snap.mc0_kbps == 0u) && snap.last_err == 0;
	printf("%s [reclaim crash-exit]: child_rc=%d active=%u rpmh_active=%u dma_live=%u mc0_kbps=%u last_err=%d\n",
	    clean ? "PASS" : "FAIL",
	    WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1,
	    snap.active, snap.rpmh_active, snap.dma_live, snap.mc0_kbps, snap.last_err);
	return clean ? 0 : 1;
}

int
main(int argc, char **argv)
{
	bool do_autoload = true, do_ioctl = true, do_vt = true, do_reclaim = true;
	bool do_720 = true, do_p010 = true, do_hlg = true, do_4k = true, do_p010_4k = false, do_hlg_4k = false;
	bool use_sw = false, allow_direct = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--autoload") == 0) {
			do_ioctl = false; do_vt = false; do_reclaim = false;
		} else if (strcmp(argv[i], "--ioctl") == 0) {
			do_autoload = false; do_vt = false; do_reclaim = false;
		} else if (strcmp(argv[i], "--vt") == 0) {
			do_ioctl = false; do_reclaim = false;
		} else if (strcmp(argv[i], "--p010") == 0) {
			do_720 = false; do_hlg = false; do_4k = false; do_reclaim = false; do_p010 = true;
		} else if (strcmp(argv[i], "--hlg") == 0) {
			do_720 = false; do_p010 = false; do_4k = false; do_reclaim = false; do_hlg = true;
		} else if (strcmp(argv[i], "--4k") == 0) {
			do_720 = false; do_p010 = false; do_hlg = false; do_reclaim = false; do_4k = true;
		} else if (strcmp(argv[i], "--p010-4k") == 0) {
			do_720 = false; do_p010 = false; do_hlg = false; do_4k = false; do_reclaim = false;
			do_p010_4k = true; do_hlg_4k = true;
		} else if (strcmp(argv[i], "--hlg-4k") == 0) {
			do_720 = false; do_p010 = false; do_hlg = false; do_4k = false; do_reclaim = false;
			do_hlg_4k = true;
		} else if (strcmp(argv[i], "--reclaim") == 0) {
			do_autoload = false; do_ioctl = false; do_vt = false; do_reclaim = true;
		} else if (strcmp(argv[i], "--software") == 0) {
			do_autoload = false; do_ioctl = false; do_reclaim = false; use_sw = true;
		} else if (strcmp(argv[i], "--direct") == 0) {
			allow_direct = true;
		} else {
			fprintf(stderr,
			    "Usage: %s [--autoload | --ioctl | --vt | --p010 | --hlg | --4k | --p010-4k | --hlg-4k | --reclaim | --software | --direct]\n",
			    argv[0]);
			return 2;
		}
	}

	printf("=== SM8750 Iris VPU v3.5 System-Wide Hardware Video Decoder Verification ===\n");
	struct iris_diag_snap diag_before, diag_after;
	struct iris_stats_snap stats_after;
	print_iris_diag("before", &diag_before);
	print_iris_stats("before", NULL);

	int fd = open("/dev/redwood-iris", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		printf("FAIL: open(/dev/redwood-iris) errno=%d\n", errno);
		return 1;
	}
	struct iris_device_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, IRIS_IOC_GET_INFO, &info) != 0) {
		printf("FAIL: IRIS_IOC_GET_INFO errno=%d\n", errno);
		close(fd);
		return 1;
	}
	printf("  GET_INFO: abi=%u flags=0x%x codecs=0x%x max=%ux%u fw=%u B\n",
	    info.version, info.flags, info.codecs_mask, info.max_width, info.max_height, info.fw_size);
	if ((info.flags & (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT)) !=
	    (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT)) {
		printf("FAIL: Iris firmware missing\n");
		close(fd);
		return 1;
	}

	int fails = 0;
	if (do_autoload) {
		fails += run_autoload_check(allow_direct);
	}
	if (do_ioctl) {
		if (do_720) {
			fails += run_ioctl_roundtrip(fd, "H264-720p", IRIS_CODEC_H264, 1280u, 720u, 15u, IRIS_TEST_SDR_709);
			fails += run_ioctl_roundtrip(fd, "HEVC-720p", IRIS_CODEC_HEVC, 1280u, 720u, 15u, IRIS_TEST_SDR_709);
		}
		if (do_p010) {
			fails += run_ioctl_roundtrip(fd, "HEVC-1080p-P010", IRIS_CODEC_HEVC, 1920u, 1080u, 10u, IRIS_TEST_HDR10_PQ);
		}
		if (do_hlg) {
			fails += run_ioctl_roundtrip(fd, "HEVC-1080p-HLG", IRIS_CODEC_HEVC, 1920u, 1080u, 10u, IRIS_TEST_BT2020_HLG);
		}
		if (do_4k) {
			fails += run_ioctl_roundtrip(fd, "HEVC-4K", IRIS_CODEC_HEVC, 3840u, 2160u, 8u, IRIS_TEST_SDR_709);
		}
		if (do_p010_4k) {
			fails += run_ioctl_roundtrip(fd, "HEVC-4K-P010", IRIS_CODEC_HEVC, 3840u, 2160u, 8u, IRIS_TEST_HDR10_PQ);
		}
		if (do_hlg_4k) {
			fails += run_ioctl_roundtrip(fd, "HEVC-4K-HLG", IRIS_CODEC_HEVC, 3840u, 2160u, 8u, IRIS_TEST_BT2020_HLG);
		}
	}
	close(fd);

	if (do_vt) {
		if (do_720) {
			fails += run_vt_roundtrip("H264-720p", kCMVideoCodecType_H264, 1280u, 720u, 30u, IRIS_TEST_SDR_709, use_sw);
			fails += run_vt_roundtrip("HEVC-720p", kCMVideoCodecType_HEVC, 1280u, 720u, 30u, IRIS_TEST_SDR_709, use_sw);
		}
		if (do_p010) {
			fails += run_vt_roundtrip("HEVC-1080p-P010", kCMVideoCodecType_HEVC, 1920u, 1080u, 12u, IRIS_TEST_HDR10_PQ, use_sw);
		}
		if (do_hlg) {
			fails += run_vt_roundtrip("HEVC-1080p-HLG", kCMVideoCodecType_HEVC, 1920u, 1080u, 12u, IRIS_TEST_BT2020_HLG, use_sw);
		}
		if (do_4k) {
			fails += run_vt_roundtrip("HEVC-4K", kCMVideoCodecType_HEVC, 3840u, 2160u, 10u, IRIS_TEST_SDR_709, use_sw);
		}
		if (do_p010_4k) {
			fails += run_vt_roundtrip("HEVC-4K-P010", kCMVideoCodecType_HEVC, 3840u, 2160u, 8u, IRIS_TEST_HDR10_PQ, use_sw);
		}
		if (do_hlg_4k) {
			fails += run_vt_roundtrip("HEVC-4K-HLG", kCMVideoCodecType_HEVC, 3840u, 2160u, 8u, IRIS_TEST_BT2020_HLG, use_sw);
		}
	}
	if (do_reclaim) {
		fails += run_abnormal_reclaim_check();
	}

	print_iris_diag("after", &diag_after);
	print_iris_stats("after", &stats_after);
	if (diag_after.valid &&
	    (diag_after.active != 0u || diag_after.rpmh_active != 0u ||
	     diag_after.dma_live != 0u || (diag_after.has_mc0_kbps && diag_after.mc0_kbps != 0u) ||
	     diag_after.last_err != 0)) {
		printf("FAIL [post-diag]: active=%u rpmh_active=%u dma_live=%u mc0_kbps=%u last_err=%d\n",
		    diag_after.active, diag_after.rpmh_active, diag_after.dma_live,
		    diag_after.mc0_kbps, diag_after.last_err);
		fails++;
	}
	if (stats_after.valid &&
	    (stats_after.faults != 0u || stats_after.hangs != 0u ||
	     stats_after.timeouts != 0u || stats_after.oob_drops != 0u ||
	     stats_after.smmu_tlb_fails != 0u)) {
		printf("FAIL [post-stats]: faults=%u hangs=%u timeouts=%u oob_drops=%u smmu_tlb_fails=%u\n",
		    stats_after.faults, stats_after.hangs, stats_after.timeouts,
		    stats_after.oob_drops, stats_after.smmu_tlb_fails);
		fails++;
	}
	printf("=== RESULT: %s (fails=%d) ===\n", fails == 0 ? "ALL_PASS" : "FAILED", fails);
	return fails == 0 ? 0 : 1;
}
