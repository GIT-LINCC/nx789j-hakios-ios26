/*
 * Standalone verification tool for SM8750 Iris VPU v3.5 hardware video decoder
 * (/dev/redwood-iris) and VideoToolbox hardware decoder plugin (iris_vt_decoder.c).
 *
 * Usage:
 *   /redwood/bin/iris_dec_test             # Phase 1 (ioctl) + Phase 2 (VT H.264 & HEVC HW round-trip)
 *   /redwood/bin/iris_dec_test --ioctl     # Direct /dev/redwood-iris encode -> decode ioctl test
 *   /redwood/bin/iris_dec_test --vt        # VideoToolbox HW round-trip only
 *   /redwood/bin/iris_dec_test --software  # Compare against Apple SW decoder
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>

#include "../patches/xnu-12377/added/bsd/sys/nx789j_iris.h"

extern void nx789j_register_iris_video_encoders(void);
extern void nx789j_register_iris_video_decoders(void);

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
		printf("  diag[%s]: %s\n", tag, buf);
	} else {
		printf("  diag[%s]: sysctl unavailable (errno=%d)\n", tag, errno);
	}
}

static void
fill_nv12_pattern(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t w, uint32_t h, uint32_t frame_idx)
{
	for (uint32_t r = 0; r < h; r++) {
		uint8_t *row = y + (size_t)r * y_stride;
		uint8_t base = (uint8_t)(24u + ((r / 2u + frame_idx * 9u) % 180u));
		for (uint32_t c = 0; c < w; c++) {
			row[c] = (uint8_t)(16u + (((c >> 3) + base) % 210u));
		}
	}
	for (uint32_t r = 0; r < h / 2u; r++) {
		uint8_t *row = uv + (size_t)r * uv_stride;
		uint8_t cb = (uint8_t)(80u + ((r / 2u + frame_idx * 3u) % 96u));
		uint8_t cr = (uint8_t)(176u - ((r / 2u + frame_idx * 5u) % 96u));
		for (uint32_t c = 0; c < w; c += 2u) {
			row[c] = cb;
			row[c + 1u] = cr;
		}
	}
}

static uint64_t
hash_nv12_planes(const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    uint32_t w, uint32_t h, uint8_t *out_min, uint8_t *out_max)
{
	uint64_t hval = UINT64_C(14695981039346656037);
	uint8_t lo = 255u, hi = 0u;
	for (uint32_t r = 0; r < h; r++) {
		const uint8_t *row = y + (size_t)r * y_stride;
		for (uint32_t c = 0; c < w; c++) {
			uint8_t v = row[c];
			hval = (hval ^ v) * UINT64_C(1099511628211);
			if (v < lo) lo = v;
			if (v > hi) hi = v;
		}
	}
	for (uint32_t r = 0; r < h / 2u; r++) {
		const uint8_t *row = uv + (size_t)r * uv_stride;
		for (uint32_t c = 0; c < w; c++) {
			uint8_t v = row[c];
			hval = (hval ^ v) * UINT64_C(1099511628211);
			if (v < lo) lo = v;
			if (v > hi) hi = v;
		}
	}
	if (out_min != NULL) *out_min = lo;
	if (out_max != NULL) *out_max = hi;
	return hval;
}

/* ---- Phase 1: Direct /dev/redwood-iris Encode -> Decode Ioctl Round-Trip --------------------- */

static int
run_ioctl_roundtrip(int fd, const char *label, uint32_t codec, uint32_t w, uint32_t h, uint32_t nframes)
{
	struct iris_session_params esp, dsp;
	memset(&esp, 0, sizeof(esp));
	esp.codec_type = codec;
	esp.width = w;
	esp.height = h;
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.fps = 30u;
	esp.bitrate_bps = 6000000u;
	esp.gop_frames = 30u;
	esp.rc_mode = IRIS_RC_MODE_VBR;

	if (ioctl(fd, IRIS_IOC_OPEN_SESSION, &esp) != 0 || esp.session_id == 0) {
		printf("FAIL [ioctl %s]: enc OPEN_SESSION errno=%d\n", label, errno);
		return 1;
	}

	memset(&dsp, 0, sizeof(dsp));
	dsp.codec_type = codec;
	dsp.width = w;
	dsp.height = h;
	dsp.domain = IRIS_DOMAIN_DECODER;
	if (ioctl(fd, IRIS_IOC_OPEN_SESSION, &dsp) != 0 || dsp.session_id == 0) {
		printf("FAIL [ioctl %s]: dec OPEN_SESSION errno=%d\n", label, errno);
		uint32_t esid = esp.session_id;
		(void)ioctl(fd, IRIS_IOC_CLOSE_SESSION, &esid);
		return 1;
	}

	uint32_t stride = (w + 127u) & ~127u;
	uint8_t *in_y = (uint8_t *)calloc((size_t)stride * h, 1u);
	uint8_t *in_uv = (uint8_t *)calloc((size_t)stride * (h / 2u), 1u);
	uint8_t *out_y = (uint8_t *)calloc((size_t)stride * h, 1u);
	uint8_t *out_uv = (uint8_t *)calloc((size_t)stride * (h / 2u), 1u);
	uint8_t *bs = (uint8_t *)malloc(1024u * 1024u);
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
		fill_nv12_pattern(in_y, stride, in_uv, stride, w, h, f);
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
		ereq.out_capacity = 1024u * 1024u;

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
			uint8_t lo = 0, hi = 0;
			last_hash = hash_nv12_planes(out_y, stride, out_uv, stride, w, h, &lo, &hi);
			if (lo >= hi) {
				printf("FAIL [ioctl %s]: flat decoded frame f=%u lo=%u hi=%u\n", label, f, lo, hi);
				ok = false;
				break;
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
		if (ioctl(fd, IRIS_IOC_DECODE_FRAME, &dreq) != 0) {
			printf("FAIL [ioctl %s]: drain step=%u errno=%d\n", label, step, errno);
			ok = false;
			break;
		}
		if ((dreq.flags & IRIS_FRAME_DECODED) != 0) {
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
	printf("PASS [ioctl %s]: %ux%u enc=%u dec=%u avg=%.2f ms/f hash=%016" PRIx64 "\n",
	    label, w, h, encoded, decoded, (double)dec_us / (double)decoded / 1000.0, last_hash);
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
		if (CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			const uint8_t *y = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
			const uint8_t *uv = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1);
			size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
			size_t uvs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
			if (y != NULL && uv != NULL && c->last_w > 0 && c->last_h > 0) {
				uint8_t lo = 255u, hi = 0u;
				c->last_hash = hash_nv12_planes(y, ys, uv, uvs,
				    (uint32_t)c->last_w, (uint32_t)c->last_h, &lo, &hi);
				if (lo >= hi) c->flat_frames++;
				else c->decoded++;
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
    uint32_t nframes, bool use_software)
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
	VTCompressionSessionPrepareToEncodeFrames(enc);

	for (uint32_t f = 0; f < nframes; f++) {
		CVPixelBufferRef pb = NULL;
		CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, w, h,
		    kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, NULL, &pb);
		if (cvr != kCVReturnSuccess || pb == NULL) {
			printf("FAIL [vt %s]: CVPixelBufferCreate err=%d\n", label, (int)cvr);
			VTCompressionSessionInvalidate(enc);
			CFRelease(enc);
			return 1;
		}
		CVPixelBufferLockBaseAddress(pb, 0);
		fill_nv12_pattern(
		    (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0),
		    CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
		    (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1),
		    CVPixelBufferGetBytesPerRowOfPlane(pb, 1),
		    w, h, f);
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

	bool pass = (wait_st == noErr) && (dc.errors == 0) && (dc.dropped == 0) &&
	    (dc.flat_frames == 0) && (dc.decoded == ec.count) &&
	    (use_software ? (hw_used != 1) : (hw_used == 1));
	double ms_per_frame = dc.decoded > 0 ? ((double)elapsed_us / (double)dc.decoded / 1000.0) : 0.0;
	printf("%s [vt %s]: %zux%zu fmt=0x%08x hw=%d in=%u out=%u err=%u drop=%u flat=%u avg=%.2f ms/f (%.1f fps) hash=%016" PRIx64 "\n",
	    pass ? "PASS" : "FAIL", label, dc.last_w, dc.last_h, (unsigned)dc.last_fmt, hw_used,
	    ec.count, dc.decoded, dc.errors, dc.dropped, dc.flat_frames,
	    ms_per_frame, ms_per_frame > 0.0 ? (1000.0 / ms_per_frame) : 0.0, dc.last_hash);
	return pass ? 0 : 1;
}

int
main(int argc, char **argv)
{
	bool do_ioctl = true, do_vt = true, use_sw = false;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--ioctl") == 0) {
			do_vt = false;
		} else if (strcmp(argv[i], "--vt") == 0) {
			do_ioctl = false;
		} else if (strcmp(argv[i], "--software") == 0) {
			do_ioctl = false;
			use_sw = true;
		} else {
			fprintf(stderr, "Usage: %s [--ioctl | --vt | --software]\n", argv[0]);
			return 2;
		}
	}

	printf("=== SM8750 Iris VPU v3.5 Hardware Video Decoder Verification ===\n");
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
	if (do_ioctl) {
		fails += run_ioctl_roundtrip(fd, "H264-720p", IRIS_CODEC_H264, 1280u, 720u, 15u);
		fails += run_ioctl_roundtrip(fd, "HEVC-720p", IRIS_CODEC_HEVC, 1280u, 720u, 15u);
	}
	close(fd);

	if (do_vt) {
		nx789j_register_iris_video_encoders();
		nx789j_register_iris_video_decoders();
		fails += run_vt_roundtrip("H264-720p", kCMVideoCodecType_H264, 1280u, 720u, 30u, use_sw);
		fails += run_vt_roundtrip("HEVC-720p", kCMVideoCodecType_HEVC, 1280u, 720u, 30u, use_sw);
	}

	print_iris_diag("after");
	printf("=== RESULT: %s (fails=%d) ===\n", fails == 0 ? "ALL_PASS" : "FAILED", fails);
	return fails == 0 ? 0 : 1;
}
