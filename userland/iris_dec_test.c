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
 *   /redwood/bin/iris_dec_test               # full suite: autoload + ioctl + VT (720p/1080p-P010/4K)
 *   /redwood/bin/iris_dec_test --autoload    # native VTIsHardwareDecodeSupported auto-load check only
 *   /redwood/bin/iris_dec_test --ioctl       # direct /dev/redwood-iris ioctl tests only
 *   /redwood/bin/iris_dec_test --vt          # VideoToolbox encode->decode HW tests only
 *   /redwood/bin/iris_dec_test --p010        # 1080p 10-bit P010 HDR10 PQ ioctl + VT only
 *   /redwood/bin/iris_dec_test --4k          # 4K (3840x2160) HEVC ioctl + VT only
 *   /redwood/bin/iris_dec_test --p010-4k     # 4K 10-bit P010 HDR10 PQ stress test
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
#include <unistd.h>
#include <mach/mach_time.h>

#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>

#include "../patches/xnu-12377/added/bsd/sys/nx789j_iris.h"

#define PIXFMT_P010_VIDEO ((OSType)0x78343230u) /* 'x420' */
#define PIXFMT_P010_FULL  ((OSType)0x78663230u) /* 'xf20' */

static uint64_t
now_us(void)
{
	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	return (mach_absolute_time() * tb.numer) / (tb.denom * 1000ULL);
}

static void
print_iris_diag(const char *tag)
{
	char buf[384];
	size_t sz = sizeof(buf) - 1u;
	memset(buf, 0, sizeof(buf));
	if (sysctlbyname("hw.nx789j_iris_diag", buf, &sz, NULL, 0) == 0) {
		printf("  [%s] hw.nx789j_iris_diag: %s\n", tag, buf);
	} else {
		printf("  [%s] hw.nx789j_iris_diag: unavailable (errno=%d)\n", tag, errno);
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

static int
run_ioctl_roundtrip(int fd, const char *label, uint32_t codec, uint32_t w, uint32_t h,
    uint32_t nframes, bool is_10bit)
{
	struct iris_session_params esp, dsp;
	memset(&esp, 0, sizeof(esp));
	esp.codec_type = codec;
	esp.width = w;
	esp.height = h;
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.fps = 30u;
	esp.bitrate_bps = (w >= 3840u) ? 28000000u : (w >= 1920u ? 10000000u : 4000000u);
	esp.gop_frames = 30u;
	esp.rc_mode = IRIS_RC_MODE_VBR;
	if (is_10bit) {
		esp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_PQ, 1u);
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

	if (!ok || encoded == 0 || decoded == 0) {
		printf("FAIL [ioctl %s]: enc=%u dec=%u\n", label, encoded, decoded);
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
};

static void
vt_enc_cb(void *refcon, void *src_refcon, OSStatus status, VTEncodeInfoFlags flags,
    CMSampleBufferRef sample_buf)
{
	(void)src_refcon;
	(void)flags;
	struct vt_enc_collector *c = (struct vt_enc_collector *)refcon;
	if (status != noErr || sample_buf == NULL) {
		c->errors++;
		return;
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
	uint64_t last_hash;
	OSType last_fmt;
	size_t last_w;
	size_t last_h;
};

static void
vt_dec_cb(void *refcon, void *src_refcon, OSStatus status, VTDecodeInfoFlags flags,
    CVImageBufferRef image, CMTime pts, CMTime duration)
{
	(void)src_refcon;
	(void)pts;
	(void)duration;
	struct vt_dec_collector *c = (struct vt_dec_collector *)refcon;
	pthread_mutex_lock(&c->lock);
	c->callbacks++;
	if (status != noErr) c->errors++;
	if ((flags & kVTDecodeInfo_FrameDropped) != 0) c->dropped++;
	if (status == noErr && image != NULL) {
		CVPixelBufferRef pb = (CVPixelBufferRef)image;
		c->last_fmt = CVPixelBufferGetPixelFormatType(pb);
		c->last_w = CVPixelBufferGetWidth(pb);
		c->last_h = CVPixelBufferGetHeight(pb);
		bool p010 = (c->last_fmt == PIXFMT_P010_VIDEO || c->last_fmt == PIXFMT_P010_FULL);
		if (CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			const uint8_t *y = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
			const uint8_t *uv = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1);
			size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
			size_t uvs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
			if (y != NULL && uv != NULL && c->last_w > 0 && c->last_h > 0) {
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
    uint32_t nframes, bool is_10bit, bool use_software)
{
	struct vt_enc_collector ec;
	memset(&ec, 0, sizeof(ec));

	VTCompressionSessionRef enc = NULL;
	OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, (int32_t)w, (int32_t)h,
	    codec, NULL, NULL, kCFAllocatorDefault, vt_enc_cb, &ec, &enc);
	if (st != noErr || enc == NULL) {
		printf("FAIL [vt %s]: VTCompressionSessionCreate err=%d\n", label, (int)st);
		return 1;
	}
	VTSessionSetProperty(enc, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
	VTSessionSetProperty(enc, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
	if (is_10bit) {
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_ProfileLevel, CFSTR("HEVC_Main10_AutoLevel"));
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_ColorPrimaries, CFSTR("ITU_R_2020"));
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_YCbCrMatrix, CFSTR("ITU_R_2020"));
		VTSessionSetProperty(enc, kVTCompressionPropertyKey_TransferFunction, CFSTR("SMPTE_ST_2084_PQ"));
	}
	VTCompressionSessionPrepareToEncodeFrames(enc);

	OSType in_fmt = is_10bit ? PIXFMT_P010_VIDEO : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
	for (uint32_t f = 0; f < nframes; f++) {
		CVPixelBufferRef pb = NULL;
		CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, w, h, in_fmt, NULL, &pb);
		if (cvr != kCVReturnSuccess || pb == NULL) {
			printf("FAIL [vt %s]: CVPixelBufferCreate(0x%08x) err=%d\n", label, (unsigned)in_fmt, (int)cvr);
			VTCompressionSessionInvalidate(enc);
			CFRelease(enc);
			return 1;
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
		st = VTCompressionSessionEncodeFrame(enc, pb, pts, dur, NULL, NULL, NULL);
		CFRelease(pb);
		if (st != noErr) {
			printf("FAIL [vt %s]: encode f=%u err=%d\n", label, f, (int)st);
			break;
		}
	}
	VTCompressionSessionCompleteFrames(enc, kCMTimeInvalid);
	VTCompressionSessionInvalidate(enc);
	CFRelease(enc);

	if (ec.count == 0 || ec.errors != 0) {
		printf("FAIL [vt %s]: enc collected=%u errors=%u\n", label, ec.count, ec.errors);
		for (uint32_t i = 0; i < ec.count; i++) CFRelease(ec.samples[i]);
		return 1;
	}

	CMVideoFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(ec.samples[0]);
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
	bool pass = (wait_st == noErr) && (dc.errors == 0) && (dc.dropped == 0) &&
	    (dc.flat_frames == 0) && (dc.decoded == ec.count) && fmt_ok &&
	    (use_software ? (hw_used != 1) : (hw_used == 1));
	double ms_per_frame = dc.decoded > 0 ? ((double)elapsed_us / (double)dc.decoded / 1000.0) : 0.0;
	printf("%s [vt %s]: %zux%zu fmt=0x%08x hw=%d id=%s in=%u out=%u err=%u drop=%u flat=%u avg=%.2f ms/f (%.1f fps) hash=%016" PRIx64 "\n",
	    pass ? "PASS" : "FAIL", label, dc.last_w, dc.last_h, (unsigned)dc.last_fmt, hw_used, did_buf,
	    ec.count, dc.decoded, dc.errors, dc.dropped, dc.flat_frames,
	    ms_per_frame, ms_per_frame > 0.0 ? (1000.0 / ms_per_frame) : 0.0, dc.last_hash);
	return pass ? 0 : 1;
}

int
main(int argc, char **argv)
{
	bool do_autoload = true, do_ioctl = true, do_vt = true;
	bool do_720 = true, do_p010 = true, do_4k = true, do_p010_4k = false;
	bool use_sw = false, allow_direct = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--autoload") == 0) {
			do_ioctl = false; do_vt = false;
		} else if (strcmp(argv[i], "--ioctl") == 0) {
			do_autoload = false; do_vt = false;
		} else if (strcmp(argv[i], "--vt") == 0) {
			do_ioctl = false;
		} else if (strcmp(argv[i], "--p010") == 0) {
			do_720 = false; do_4k = false; do_p010 = true;
		} else if (strcmp(argv[i], "--4k") == 0) {
			do_720 = false; do_p010 = false; do_4k = true;
		} else if (strcmp(argv[i], "--p010-4k") == 0) {
			do_720 = false; do_p010 = false; do_4k = false; do_p010_4k = true;
		} else if (strcmp(argv[i], "--software") == 0) {
			do_autoload = false; do_ioctl = false; use_sw = true;
		} else if (strcmp(argv[i], "--direct") == 0) {
			allow_direct = true;
		} else {
			fprintf(stderr,
			    "Usage: %s [--autoload | --ioctl | --vt | --p010 | --4k | --p010-4k | --software | --direct]\n",
			    argv[0]);
			return 2;
		}
	}

	printf("=== SM8750 Iris VPU v3.5 System-Wide Hardware Video Decoder Verification ===\n");
	print_iris_diag("before");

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
			fails += run_ioctl_roundtrip(fd, "H264-720p", IRIS_CODEC_H264, 1280u, 720u, 15u, false);
			fails += run_ioctl_roundtrip(fd, "HEVC-720p", IRIS_CODEC_HEVC, 1280u, 720u, 15u, false);
		}
		if (do_p010) {
			fails += run_ioctl_roundtrip(fd, "HEVC-1080p-P010", IRIS_CODEC_HEVC, 1920u, 1080u, 10u, true);
		}
		if (do_4k) {
			fails += run_ioctl_roundtrip(fd, "HEVC-4K", IRIS_CODEC_HEVC, 3840u, 2160u, 8u, false);
		}
		if (do_p010_4k) {
			fails += run_ioctl_roundtrip(fd, "HEVC-4K-P010", IRIS_CODEC_HEVC, 3840u, 2160u, 8u, true);
		}
	}
	close(fd);

	if (do_vt) {
		if (do_720) {
			fails += run_vt_roundtrip("H264-720p", kCMVideoCodecType_H264, 1280u, 720u, 30u, false, use_sw);
			fails += run_vt_roundtrip("HEVC-720p", kCMVideoCodecType_HEVC, 1280u, 720u, 30u, false, use_sw);
		}
		if (do_p010) {
			fails += run_vt_roundtrip("HEVC-1080p-P010", kCMVideoCodecType_HEVC, 1920u, 1080u, 12u, true, use_sw);
		}
		if (do_4k) {
			fails += run_vt_roundtrip("HEVC-4K", kCMVideoCodecType_HEVC, 3840u, 2160u, 10u, false, use_sw);
		}
		if (do_p010_4k) {
			fails += run_vt_roundtrip("HEVC-4K-P010", kCMVideoCodecType_HEVC, 3840u, 2160u, 8u, true, use_sw);
		}
	}

	print_iris_diag("after");
	printf("=== RESULT: %s (fails=%d) ===\n", fails == 0 ? "ALL_PASS" : "FAILED", fails);
	return fails == 0 ? 0 : 1;
}
