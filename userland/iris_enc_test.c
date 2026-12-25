// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Standalone verification tool for SM8750 Iris VPU v3.5 hardware encoder (/dev/redwood-iris)
 * and system-wide native VideoToolbox hardware encoder plugin auto-loading
 * (/System/Library/VideoEncoders/HEVCH9.videoencoder -> /redwood/lib/libredwood-vt.dylib).
 *
 * Usage:
 *   /redwood/bin/iris_enc_test            # runs Phase 1 (ioctl) + Phase 2 (VideoToolbox) + GPU-ISP
 *   /redwood/bin/iris_enc_test --ioctl    # ioctl-only bring-up test
 *   /redwood/bin/iris_enc_test --vt       # VideoToolbox-only native auto-load test
 *   /redwood/bin/iris_enc_test --p010     # VideoToolbox 10-bit P010/Main10 (1080p/4K60/CVBuf) only
 *   /redwood/bin/iris_enc_test --direct   # fallback dlopen(/redwood/lib/libredwood-vt.dylib)
 */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <mach/mach_time.h>

#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>

#include "../patches/xnu-12377/added/bsd/sys/nx789j_iris.h"
#include "camera_isp.h"
#include "camera_isp_gpu.h"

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
fill_nv12_pattern(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t w, uint32_t h, uint32_t frame_idx)
{
	for (uint32_t r = 0; r < h; r++) {
		uint8_t *row = y + (size_t)r * y_stride;
		uint8_t base = (uint8_t)(16u + ((r + frame_idx * 7u) % 210u));
		for (uint32_t c = 0; c < w; c++) {
			row[c] = (uint8_t)(16u + (((c >> 2) + base) % 219u));
		}
	}
	for (uint32_t r = 0; r < h / 2u; r++) {
		uint8_t *row = uv + (size_t)r * uv_stride;
		uint8_t cb = (uint8_t)(64u + ((r + frame_idx * 3u) % 128u));
		uint8_t cr = (uint8_t)(192u - ((r + frame_idx * 5u) % 128u));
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

static bool
annexb_has_start_code(const uint8_t *buf, uint32_t len)
{
	if (len < 5u) return false;
	return (buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 1) ||
	       (buf[0] == 0 && buf[1] == 0 && buf[2] == 1);
}

static int
run_ioctl_case(int fd, const char *label, uint32_t codec, uint32_t w, uint32_t h,
    uint32_t fps, uint32_t bitrate, uint32_t nframes)
{
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = codec;
	sp.width = w;
	sp.height = h;
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.fps = fps;
	sp.bitrate_bps = bitrate;
	sp.gop_frames = fps;
	sp.rc_mode = IRIS_RC_MODE_VBR;

	uint64_t t0 = now_us();
	if (ioctl(fd, IRIS_IOC_OPEN_SESSION, &sp) != 0) {
		printf("FAIL [%s]: OPEN_SESSION errno=%d\n", label, errno);
		return 1;
	}
	uint64_t open_us = now_us() - t0;

	size_t y_stride = (w + 63u) & ~63u;
	size_t uv_stride = y_stride;
	uint8_t *y_buf = (uint8_t *)malloc(y_stride * h);
	uint8_t *uv_buf = (uint8_t *)malloc(uv_stride * (h / 2u));
	uint32_t out_cap = 2u * 1024u * 1024u;
	uint8_t *out_buf = (uint8_t *)malloc(out_cap);
	if (!y_buf || !uv_buf || !out_buf) {
		printf("FAIL [%s]: OOM\n", label);
		free(y_buf); free(uv_buf); free(out_buf);
		ioctl(fd, IRIS_IOC_CLOSE_SESSION, &sp.session_id);
		return 1;
	}

	uint32_t emitted = 0, keyframes = 0, bad_sc = 0;
	uint64_t total_bytes = 0, total_hw_us = 0, max_hw_us = 0;
	uint64_t t_enc0 = now_us();
	int fail = 0;

	for (uint32_t i = 0; i < nframes; i++) {
		fill_nv12_pattern(y_buf, y_stride, uv_buf, uv_stride, w, h, i);
		struct iris_encode_frame ef;
		memset(&ef, 0, sizeof(ef));
		ef.session_id = sp.session_id;
		ef.flags = (i == 0) ? IRIS_ENC_FLAG_FORCE_KEYFRAME : 0u;
		ef.in_user_y = (uint64_t)(uintptr_t)y_buf;
		ef.in_user_uv = (uint64_t)(uintptr_t)uv_buf;
		ef.in_y_stride = (uint32_t)y_stride;
		ef.in_uv_stride = (uint32_t)uv_stride;
		ef.in_tag = (uint64_t)(i + 1u);
		ef.out_user_addr = (uint64_t)(uintptr_t)out_buf;
		ef.out_capacity = out_cap;

		if (ioctl(fd, IRIS_IOC_ENCODE_FRAME, &ef) != 0) {
			printf("FAIL [%s]: ENCODE_FRAME #%u errno=%d\n", label, i, errno);
			fail = 1;
			break;
		}
		if ((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0) {
			emitted++;
			total_bytes += ef.out_len;
			total_hw_us += ef.encode_us;
			if (ef.encode_us > max_hw_us) max_hw_us = ef.encode_us;
			if ((ef.flags & IRIS_ENC_OUT_KEYFRAME) != 0) keyframes++;
			if (!annexb_has_start_code(out_buf, ef.out_len)) bad_sc++;
		}
	}

	/* Drain remaining frames */
	if (!fail) {
		for (uint32_t d = 0; d < 16u; d++) {
			struct iris_encode_frame ef;
			memset(&ef, 0, sizeof(ef));
			ef.session_id = sp.session_id;
			ef.flags = IRIS_ENC_FLAG_DRAIN;
			ef.out_user_addr = (uint64_t)(uintptr_t)out_buf;
			ef.out_capacity = out_cap;
			if (ioctl(fd, IRIS_IOC_ENCODE_FRAME, &ef) != 0) {
				printf("FAIL [%s]: DRAIN #%u errno=%d\n", label, d, errno);
				fail = 1;
				break;
			}
			if ((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0) {
				emitted++;
				total_bytes += ef.out_len;
				total_hw_us += ef.encode_us;
				if (ef.encode_us > max_hw_us) max_hw_us = ef.encode_us;
				if ((ef.flags & IRIS_ENC_OUT_KEYFRAME) != 0) keyframes++;
				if (!annexb_has_start_code(out_buf, ef.out_len)) bad_sc++;
			}
			if ((ef.flags & IRIS_ENC_OUT_EOS) != 0) {
				break;
			}
		}
	}
	uint64_t wall_us = now_us() - t_enc0;

	uint32_t sid = sp.session_id;
	if (ioctl(fd, IRIS_IOC_CLOSE_SESSION, &sid) != 0) {
		printf("FAIL [%s]: CLOSE_SESSION errno=%d\n", label, errno);
		fail = 1;
	}
	free(y_buf); free(uv_buf); free(out_buf);

	double avg_ms = emitted > 0 ? (double)total_hw_us / emitted / 1000.0 : 0.0;
	double max_ms = (double)max_hw_us / 1000.0;
	double fps_eff = wall_us > 0 ? (double)emitted * 1e6 / (double)wall_us : 0.0;
	if (emitted < nframes || keyframes == 0 || bad_sc > 0) {
		fail = 1;
	}
	printf("%s [%s]: sid=%u open=%.1fms frames=%u/%u kf=%u bytes=%llu bad_sc=%u "
	    "hw_avg=%.2fms hw_max=%.2fms eff_fps=%.1f\n",
	    fail ? "FAIL" : "PASS", label, sp.session_id,
	    (double)open_us / 1000.0, emitted, nframes, keyframes,
	    (unsigned long long)total_bytes, bad_sc, avg_ms, max_ms, fps_eff);
	return fail;
}

static int
run_ioctl_case_p010(int fd, const char *label, uint32_t w, uint32_t h,
    uint32_t fps, uint32_t bitrate, uint32_t nframes, uint32_t color_space)
{
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = w;
	sp.height = h;
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.fps = fps;
	sp.bitrate_bps = bitrate;
	sp.gop_frames = fps;
	sp.profile = IRIS_HEVC_PROFILE_MAIN10;
	sp.rc_mode = IRIS_RC_MODE_VBR;
	sp.color_full_range = IRIS_COLOR_PACK(0u, color_space, 1u);

	uint64_t t0 = now_us();
	if (ioctl(fd, IRIS_IOC_OPEN_SESSION, &sp) != 0) {
		printf("FAIL [%s]: OPEN_SESSION(P010 Main10) errno=%d\n", label, errno);
		return 1;
	}
	uint64_t open_us = now_us() - t0;

	size_t y_stride = ((size_t)w * 2u + 255u) & ~255u;
	size_t uv_stride = y_stride;
	uint16_t *y_buf = (uint16_t *)malloc(y_stride * h);
	uint16_t *uv_buf = (uint16_t *)malloc(uv_stride * (h / 2u));
	uint32_t out_cap = 3u * 1024u * 1024u;
	uint8_t *out_buf = (uint8_t *)malloc(out_cap);
	if (!y_buf || !uv_buf || !out_buf) {
		printf("FAIL [%s]: OOM\n", label);
		free(y_buf); free(uv_buf); free(out_buf);
		ioctl(fd, IRIS_IOC_CLOSE_SESSION, &sp.session_id);
		return 1;
	}

	uint32_t emitted = 0, keyframes = 0, bad_sc = 0;
	uint64_t total_bytes = 0, total_hw_us = 0, max_hw_us = 0;
	uint64_t t_enc0 = now_us();
	int fail = 0;

	for (uint32_t i = 0; i < nframes; i++) {
		fill_p010_pattern(y_buf, y_stride, uv_buf, uv_stride, w, h, i);
		struct iris_encode_frame ef;
		memset(&ef, 0, sizeof(ef));
		ef.session_id = sp.session_id;
		ef.flags = (i == 0) ? IRIS_ENC_FLAG_FORCE_KEYFRAME : 0u;
		ef.in_user_y = (uint64_t)(uintptr_t)y_buf;
		ef.in_user_uv = (uint64_t)(uintptr_t)uv_buf;
		ef.in_y_stride = (uint32_t)y_stride;
		ef.in_uv_stride = (uint32_t)uv_stride;
		ef.in_tag = (uint64_t)(i + 1u);
		ef.out_user_addr = (uint64_t)(uintptr_t)out_buf;
		ef.out_capacity = out_cap;

		if (ioctl(fd, IRIS_IOC_ENCODE_FRAME, &ef) != 0) {
			printf("FAIL [%s]: ENCODE_FRAME(P010) #%u errno=%d\n", label, i, errno);
			fail = 1;
			break;
		}
		if ((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0) {
			emitted++;
			total_bytes += ef.out_len;
			total_hw_us += ef.encode_us;
			if (ef.encode_us > max_hw_us) max_hw_us = ef.encode_us;
			if ((ef.flags & IRIS_ENC_OUT_KEYFRAME) != 0) keyframes++;
			if (!annexb_has_start_code(out_buf, ef.out_len)) bad_sc++;
		}
	}

	if (!fail) {
		for (uint32_t d = 0; d < 16u; d++) {
			struct iris_encode_frame ef;
			memset(&ef, 0, sizeof(ef));
			ef.session_id = sp.session_id;
			ef.flags = IRIS_ENC_FLAG_DRAIN;
			ef.out_user_addr = (uint64_t)(uintptr_t)out_buf;
			ef.out_capacity = out_cap;
			if (ioctl(fd, IRIS_IOC_ENCODE_FRAME, &ef) != 0) {
				printf("FAIL [%s]: DRAIN(P010) #%u errno=%d\n", label, d, errno);
				fail = 1;
				break;
			}
			if ((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0) {
				emitted++;
				total_bytes += ef.out_len;
				total_hw_us += ef.encode_us;
				if (ef.encode_us > max_hw_us) max_hw_us = ef.encode_us;
				if ((ef.flags & IRIS_ENC_OUT_KEYFRAME) != 0) keyframes++;
				if (!annexb_has_start_code(out_buf, ef.out_len)) bad_sc++;
			}
			if ((ef.flags & IRIS_ENC_OUT_EOS) != 0) {
				break;
			}
		}
	}
	uint64_t wall_us = now_us() - t_enc0;

	uint32_t sid = sp.session_id;
	if (ioctl(fd, IRIS_IOC_CLOSE_SESSION, &sid) != 0) {
		printf("FAIL [%s]: CLOSE_SESSION errno=%d\n", label, errno);
		fail = 1;
	}
	free(y_buf); free(uv_buf); free(out_buf);

	double avg_ms = emitted > 0 ? (double)total_hw_us / emitted / 1000.0 : 0.0;
	double max_ms = (double)max_hw_us / 1000.0;
	double fps_eff = wall_us > 0 ? (double)emitted * 1e6 / (double)wall_us : 0.0;
	if (emitted < nframes || keyframes == 0 || bad_sc > 0) {
		fail = 1;
	}
	printf("%s [%s]: sid=%u P010/Main10 open=%.1fms frames=%u/%u kf=%u bytes=%llu bad_sc=%u "
	    "hw_avg=%.2fms hw_max=%.2fms eff_fps=%.1f\n",
	    fail ? "FAIL" : "PASS", label, sp.session_id,
	    (double)open_us / 1000.0, emitted, nframes, keyframes,
	    (unsigned long long)total_bytes, bad_sc, avg_ms, max_ms, fps_eff);
	return fail;
}

struct vt_cb_state {
	uint32_t frames;
	uint32_t keyframes;
	uint32_t errors;
	OSStatus first_err;
	uint64_t total_bytes;
	bool     fmt_ok;
	bool     fmt_bt2020;
	bool     fmt_hlg;
	bool     fmt_pq;
	bool     fmt_mdcv;
	bool     fmt_clli;
};

static void
vt_output_cb(void *outputCallbackRefCon, void *sourceFrameRefCon, OSStatus status,
    VTEncodeInfoFlags infoFlags, CMSampleBufferRef sampleBuffer)
{
	(void)sourceFrameRefCon;
	(void)infoFlags;
	struct vt_cb_state *st = (struct vt_cb_state *)outputCallbackRefCon;
	if (status != noErr || sampleBuffer == NULL) {
		if (st->errors == 0) {
			st->first_err = status;
		}
		st->errors++;
		return;
	}
	CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sampleBuffer);
	size_t blen = bb != NULL ? CMBlockBufferGetDataLength(bb) : 0;
	if (blen == 0) {
		st->errors++;
		return;
	}
	CMFormatDescriptionRef fd = CMSampleBufferGetFormatDescription(sampleBuffer);
	if (fd != NULL) {
		st->fmt_ok = true;
		CFPropertyListRef cp = CMFormatDescriptionGetExtension(fd, CFSTR("CVImageBufferColorPrimaries"));
		if (cp != NULL && CFGetTypeID(cp) == CFStringGetTypeID() &&
		    CFEqual(cp, CFSTR("ITU_R_2020"))) {
			st->fmt_bt2020 = true;
		}
		CFPropertyListRef tf = CMFormatDescriptionGetExtension(fd, CFSTR("CVImageBufferTransferFunction"));
		if (tf != NULL && CFGetTypeID(tf) == CFStringGetTypeID()) {
			if (CFEqual(tf, CFSTR("ITU_R_2100_HLG"))) {
				st->fmt_hlg = true;
			} else if (CFEqual(tf, CFSTR("SMPTE_ST_2084_PQ"))) {
				st->fmt_pq = true;
			}
		}
		CFPropertyListRef md = CMFormatDescriptionGetExtension(fd, CFSTR("MasteringDisplayColorVolume"));
		if (md != NULL && CFGetTypeID(md) == CFDataGetTypeID() &&
		    CFDataGetLength((CFDataRef)md) >= 24) {
			st->fmt_mdcv = true;
		}
		CFPropertyListRef cl = CMFormatDescriptionGetExtension(fd, CFSTR("ContentLightLevelInfo"));
		if (cl != NULL && CFGetTypeID(cl) == CFDataGetTypeID() &&
		    CFDataGetLength((CFDataRef)cl) >= 4) {
			st->fmt_clli = true;
		}
	}
	st->frames++;
	st->total_bytes += blen;

	CFArrayRef atts = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
	bool not_sync = false;
	if (atts != NULL && CFArrayGetCount(atts) > 0) {
		CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(atts, 0);
		CFBooleanRef ns = d != NULL ? CFDictionaryGetValue(d, kCMSampleAttachmentKey_NotSync) : NULL;
		if (ns != NULL && CFBooleanGetValue(ns)) {
			not_sync = true;
		}
	}
	if (!not_sync) {
		st->keyframes++;
	}
}

static int
run_vt_case(const char *label, CMVideoCodecType codec, int32_t w, int32_t h,
    int32_t fps, int32_t bitrate, uint32_t nframes)
{
	struct vt_cb_state cb = { 0 };
	VTCompressionSessionRef sess = NULL;

	OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, w, h, codec,
	    NULL, NULL, kCFAllocatorDefault, vt_output_cb, &cb, &sess);
	if (st != noErr || sess == NULL) {
		printf("FAIL [VT %s]: Create failed (%d)\n", label, (int)st);
		return 1;
	}

	CFBooleanRef using_hw = NULL;
	(void)VTSessionCopyProperty(sess, CFSTR("UsingHardwareAcceleratedVideoEncoder"),
	    kCFAllocatorDefault, &using_hw);
	bool hw_flag = (using_hw != NULL && CFGetTypeID(using_hw) == CFBooleanGetTypeID() &&
	    CFBooleanGetValue(using_hw));
	if (using_hw) CFRelease(using_hw);

	CFStringRef cf_eid = NULL;
	char eid_buf[96] = "<none>";
	(void)VTSessionCopyProperty(sess, CFSTR("EncoderID"), kCFAllocatorDefault, &cf_eid);
	if (cf_eid != NULL && CFGetTypeID(cf_eid) == CFStringGetTypeID()) {
		(void)CFStringGetCString(cf_eid, eid_buf, sizeof(eid_buf), kCFStringEncodingUTF8);
	}
	if (cf_eid) CFRelease(cf_eid);
	if (!hw_flag && strstr(eid_buf, "iris") != NULL) {
		hw_flag = true;
	}

	CFNumberRef cf_br = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &bitrate);
	CFNumberRef cf_fps = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fps);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_AverageBitRate, cf_br);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
	CFRelease(cf_br);
	CFRelease(cf_fps);

	st = VTCompressionSessionPrepareToEncodeFrames(sess);
	if (st != noErr) {
		printf("FAIL [VT %s]: Prepare failed (%d)\n", label, (int)st);
		VTCompressionSessionInvalidate(sess);
		CFRelease(sess);
		return 1;
	}

	CVPixelBufferRef pb = NULL;
	CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, (size_t)w, (size_t)h,
	    kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, NULL, &pb);
	if (cvr != kCVReturnSuccess || pb == NULL) {
		printf("FAIL [VT %s]: CVPixelBufferCreate failed (%d)\n", label, (int)cvr);
		VTCompressionSessionInvalidate(sess);
		CFRelease(sess);
		return 1;
	}

	uint64_t t0 = now_us();
	for (uint32_t i = 0; i < nframes; i++) {
		CVPixelBufferLockBaseAddress(pb, 0);
		fill_nv12_pattern(
		    CVPixelBufferGetBaseAddressOfPlane(pb, 0), CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
		    CVPixelBufferGetBaseAddressOfPlane(pb, 1), CVPixelBufferGetBytesPerRowOfPlane(pb, 1),
		    (uint32_t)w, (uint32_t)h, i);
		CVPixelBufferUnlockBaseAddress(pb, 0);

		CMTime pts = CMTimeMake((int64_t)i, fps);
		CMTime dur = CMTimeMake(1, fps);
		st = VTCompressionSessionEncodeFrame(sess, pb, pts, dur, NULL, NULL, NULL);
		if (st != noErr) {
			printf("FAIL [VT %s]: EncodeFrame #%u failed (%d)\n", label, i, (int)st);
			cb.errors++;
			break;
		}
	}
	uint64_t t_drain0 = now_us();
	st = VTCompressionSessionCompleteFrames(sess, kCMTimeInvalid);
	uint64_t drain_us = now_us() - t_drain0;
	uint64_t total_us = now_us() - t0;

	CVPixelBufferRelease(pb);
	VTCompressionSessionInvalidate(sess);
	CFRelease(sess);

	int fail = (st != noErr || cb.errors > 0 || cb.frames < nframes || cb.keyframes == 0 || !cb.fmt_ok || !hw_flag);
	printf("%s [VT %s]: hw=%d eid=%s frames=%u/%u kf=%u bytes=%llu fmt=%d err=%u(st=%d) total=%.1fms drain=%.1fms fps=%.1f\n",
	    fail ? "FAIL" : "PASS", label, hw_flag ? 1 : 0, eid_buf, cb.frames, nframes, cb.keyframes,
	    (unsigned long long)cb.total_bytes, cb.fmt_ok ? 1 : 0, cb.errors, (int)cb.first_err,
	    (double)total_us / 1000.0, (double)drain_us / 1000.0,
	    total_us > 0 ? (double)cb.frames * 1e6 / (double)total_us : 0.0);
	return fail;
}

static int
run_vt_p010_case(const char *label, int32_t w, int32_t h, int32_t fps, int32_t bitrate,
    uint32_t nframes, bool use_pq, bool attach_on_pixelbuf, bool hdr_meta_none,
    bool test_mid_flush_and_fkf)
{
	struct vt_cb_state cb = { 0 };
	VTCompressionSessionRef sess = NULL;

	OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, w, h, kCMVideoCodecType_HEVC,
	    NULL, NULL, kCFAllocatorDefault, vt_output_cb, &cb, &sess);
	if (st != noErr || sess == NULL) {
		printf("FAIL [VT %s]: Create failed (%d)\n", label, (int)st);
		return 1;
	}

	CFBooleanRef using_hw = NULL;
	(void)VTSessionCopyProperty(sess, CFSTR("UsingHardwareAcceleratedVideoEncoder"),
	    kCFAllocatorDefault, &using_hw);
	bool hw_flag = (using_hw != NULL && CFGetTypeID(using_hw) == CFBooleanGetTypeID() &&
	    CFBooleanGetValue(using_hw));
	if (using_hw) CFRelease(using_hw);

	CFStringRef cf_eid = NULL;
	char eid_buf[96] = "<none>";
	(void)VTSessionCopyProperty(sess, CFSTR("EncoderID"), kCFAllocatorDefault, &cf_eid);
	if (cf_eid != NULL && CFGetTypeID(cf_eid) == CFStringGetTypeID()) {
		(void)CFStringGetCString(cf_eid, eid_buf, sizeof(eid_buf), kCFStringEncodingUTF8);
	}
	if (cf_eid) CFRelease(cf_eid);
	if (!hw_flag && strstr(eid_buf, "iris") != NULL) {
		hw_flag = true;
	}

	CFNumberRef cf_br = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &bitrate);
	CFNumberRef cf_fps = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fps);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_ProfileLevel, CFSTR("HEVC_Main10_AutoLevel"));
	if (!attach_on_pixelbuf) {
		(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_ColorPrimaries, CFSTR("ITU_R_2020"));
		(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_YCbCrMatrix, CFSTR("ITU_R_2020"));
		(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_TransferFunction,
		    use_pq ? CFSTR("SMPTE_ST_2084_PQ") : CFSTR("ITU_R_2100_HLG"));
	}
	if (hdr_meta_none) {
		(void)VTSessionSetProperty(sess, CFSTR("HDRMetadataInsertionMode"), CFSTR("None"));
	}
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_AverageBitRate, cf_br);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
	(void)VTSessionSetProperty(sess, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
	CFRelease(cf_br);
	CFRelease(cf_fps);

	CFStringRef cf_pl = NULL;
	char pl_buf[64] = "<none>";
	(void)VTSessionCopyProperty(sess, kVTCompressionPropertyKey_ProfileLevel, kCFAllocatorDefault, &cf_pl);
	if (cf_pl != NULL && CFGetTypeID(cf_pl) == CFStringGetTypeID()) {
		(void)CFStringGetCString(cf_pl, pl_buf, sizeof(pl_buf), kCFStringEncodingUTF8);
	}
	if (cf_pl) CFRelease(cf_pl);
	bool pl_ok = (strstr(pl_buf, "Main10") != NULL);

	if (!attach_on_pixelbuf) {
		st = VTCompressionSessionPrepareToEncodeFrames(sess);
		if (st != noErr) {
			printf("FAIL [VT %s]: Prepare(Main10) failed (%d)\n", label, (int)st);
			VTCompressionSessionInvalidate(sess);
			CFRelease(sess);
			return 1;
		}
	}

	/*
	 * Create an IOSurface-backed P010 CVPixelBuffer with standard BT.2020 + HLG/PQ color
	 * attachments: on iOS 26.6.2 (23G90), VideoToolbox enables VTHDRImageStatisticsGenerationSession
	 * for HEVC Main10 HLG (HDRMetadataInsertionMode=Auto) and returns kVTParameterErr (-12902)
	 * before reaching the codec plugin if CVImageBufferTransferFunction is missing on the buffer.
	 */
	CFDictionaryRef iosurf_empty = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	const void *pb_k[1] = { kCVPixelBufferIOSurfacePropertiesKey };
	const void *pb_v[1] = { iosurf_empty };
	CFDictionaryRef pb_attrs = (iosurf_empty != NULL) ?
	    CFDictionaryCreate(kCFAllocatorDefault, pb_k, pb_v, 1,
	        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) : NULL;
	CVPixelBufferRef pb = NULL;
	CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, (size_t)w, (size_t)h,
	    0x78343230u /* 'x420' P010 */, pb_attrs, &pb);
	if (pb_attrs != NULL) CFRelease(pb_attrs);
	if (iosurf_empty != NULL) CFRelease(iosurf_empty);
	if (cvr != kCVReturnSuccess || pb == NULL) {
		printf("FAIL [VT %s]: CVPixelBufferCreate(x420) failed (%d)\n", label, (int)cvr);
		VTCompressionSessionInvalidate(sess);
		CFRelease(sess);
		return 1;
	}
	CVBufferSetAttachment(pb, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"),
	    kCVAttachmentMode_ShouldPropagate);
	CVBufferSetAttachment(pb, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"),
	    kCVAttachmentMode_ShouldPropagate);
	CVBufferSetAttachment(pb, CFSTR("CVImageBufferTransferFunction"),
	    use_pq ? CFSTR("SMPTE_ST_2084_PQ") : CFSTR("ITU_R_2100_HLG"),
	    kCVAttachmentMode_ShouldPropagate);
	if (attach_on_pixelbuf) {
		static const uint8_t mdcv_bt2020[24] = {
			0x33, 0xc2, 0x86, 0xc4, 0x1d, 0x4c, 0x0b, 0xb8,
			0x84, 0xd0, 0x3e, 0x80, 0x3d, 0x13, 0x40, 0x42,
			0x00, 0x98, 0x96, 0x80, 0x00, 0x00, 0x00, 0x32
		};
		static const uint8_t clli_1000[4] = { 0x03, 0xe8, 0x01, 0x90 };
		CFDataRef cf_md = CFDataCreate(kCFAllocatorDefault, mdcv_bt2020, sizeof(mdcv_bt2020));
		CFDataRef cf_cl = CFDataCreate(kCFAllocatorDefault, clli_1000, sizeof(clli_1000));
		if (cf_md != NULL) {
			CVBufferSetAttachment(pb, CFSTR("MasteringDisplayColorVolume"), cf_md,
			    kCVAttachmentMode_ShouldPropagate);
			CFRelease(cf_md);
		}
		if (cf_cl != NULL) {
			CVBufferSetAttachment(pb, CFSTR("ContentLightLevelInfo"), cf_cl,
			    kCVAttachmentMode_ShouldPropagate);
			CFRelease(cf_cl);
		}
	}

	CFDictionaryRef fkf_dict = NULL;
	if (test_mid_flush_and_fkf) {
		const void *k = kVTEncodeFrameOptionKey_ForceKeyFrame;
		const void *v = kCFBooleanTrue;
		fkf_dict = CFDictionaryCreate(kCFAllocatorDefault, &k, &v, 1,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	}

	uint32_t mid = nframes / 2u;
	uint64_t t0 = now_us();
	for (uint32_t i = 0; i < nframes; i++) {
		CVPixelBufferLockBaseAddress(pb, 0);
		fill_p010_pattern(
		    (uint16_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0), CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
		    (uint16_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1), CVPixelBufferGetBytesPerRowOfPlane(pb, 1),
		    (uint32_t)w, (uint32_t)h, i);
		CVPixelBufferUnlockBaseAddress(pb, 0);

		CMTime pts = CMTimeMake((int64_t)i, fps);
		CMTime dur = CMTimeMake(1, fps);
		CFDictionaryRef fp = (test_mid_flush_and_fkf && i == mid) ? fkf_dict : NULL;
		st = VTCompressionSessionEncodeFrame(sess, pb, pts, dur, fp, NULL, NULL);
		if (st != noErr) {
			printf("FAIL [VT %s]: EncodeFrame(P010) #%u failed (%d)\n", label, i, (int)st);
			cb.errors++;
			break;
		}
		if (test_mid_flush_and_fkf && i + 1u == mid) {
			st = VTCompressionSessionCompleteFrames(sess, kCMTimeInvalid);
			if (st != noErr) {
				printf("FAIL [VT %s]: mid CompleteFrames failed (%d)\n", label, (int)st);
				cb.errors++;
				break;
			}
		}
	}
	uint64_t t_drain0 = now_us();
	st = VTCompressionSessionCompleteFrames(sess, kCMTimeInvalid);
	uint64_t drain_us = now_us() - t_drain0;
	uint64_t total_us = now_us() - t0;

	if (fkf_dict != NULL) CFRelease(fkf_dict);
	CVPixelBufferRelease(pb);
	VTCompressionSessionInvalidate(sess);
	CFRelease(sess);

	bool hdr_meta_ok = cb.fmt_bt2020 && (use_pq ? cb.fmt_pq : cb.fmt_hlg) &&
	    (!attach_on_pixelbuf || (cb.fmt_mdcv && cb.fmt_clli));
	uint32_t min_kf = test_mid_flush_and_fkf ? 2u : 1u;
	int fail = (st != noErr || cb.errors > 0 || cb.frames < nframes || cb.keyframes < min_kf ||
	    !cb.fmt_ok || !hw_flag || !pl_ok || !hdr_meta_ok);
	printf("%s [VT %s]: hw=%d eid=%s pl=%s hdr_meta=%s P010/Main10 frames=%u/%u kf=%u/%u bytes=%llu "
	    "fmt(ok=%d 2020=%d hlg=%d pq=%d mdcv=%d clli=%d) err=%u(st=%d) total=%.1fms drain=%.1fms fps=%.1f\n",
	    fail ? "FAIL" : "PASS", label, hw_flag ? 1 : 0, eid_buf, pl_buf,
	    hdr_meta_none ? "none" : "auto",
	    cb.frames, nframes, cb.keyframes, min_kf,
	    (unsigned long long)cb.total_bytes, cb.fmt_ok ? 1 : 0,
	    cb.fmt_bt2020 ? 1 : 0, cb.fmt_hlg ? 1 : 0, cb.fmt_pq ? 1 : 0,
	    cb.fmt_mdcv ? 1 : 0, cb.fmt_clli ? 1 : 0,
	    cb.errors, (int)cb.first_err,
	    (double)total_us / 1000.0, (double)drain_us / 1000.0,
	    total_us > 0 ? (double)cb.frames * 1e6 / (double)total_us : 0.0);
	return fail;
}

static int
run_gpu_isp_case(const char *label, uint32_t raw_w, uint32_t raw_h,
    uint32_t out_w, uint32_t out_h, bool still)
{
	setenv("REDWOOD_GPU_ISP", "all", 1);
	struct isp isp;
	isp_init(&isp);
	isp.wb[0] = 1.65f;
	isp.wb[1] = 1.0f;
	isp.wb[2] = 1.45f;
	/* Keep isp.drc = 1.0f matching isp_init(&isp)'s gamma LUT for exact CPU/GPU parity */
	isp.lsc.on = true;
	for (int c = 0; c < 3; c++) {
		for (int ly = 0; ly < LSC_H; ly++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				float dx = ((float)lx - 8.0f) / 8.0f;
				float dy = ((float)ly - 6.0f) / 6.0f;
				isp.lsc.gain[c][ly][lx] = 1.0f + 0.35f * (dx * dx + dy * dy);
			}
		}
	}

	uint32_t raw_stride = ((raw_w * 5u / 4u) + 15u) & ~15u;
	size_t raw_bytes = (size_t)raw_h * raw_stride;
	uint8_t *raw = (uint8_t *)calloc(1, raw_bytes);
	size_t y_stride = (out_w + 63u) & ~63u;
	size_t uv_stride = y_stride;
	size_t y_bytes = (size_t)out_h * y_stride;
	size_t uv_bytes = (size_t)(out_h / 2u) * uv_stride;
	uint8_t *gy = (uint8_t *)malloc(y_bytes);
	uint8_t *guv = (uint8_t *)malloc(uv_bytes);
	uint8_t *cy = (uint8_t *)malloc(y_bytes);
	uint8_t *cuv = (uint8_t *)malloc(uv_bytes);
	if (!raw || !gy || !guv || !cy || !cuv) {
		printf("FAIL [GPU-ISP %s]: OOM\n", label);
		free(raw); free(gy); free(guv); free(cy); free(cuv);
		return 1;
	}

	/* Fill synthetic 10-bit Bayer gradient (black=64, signal 120..880) */
	for (uint32_t r = 0; r < raw_h; r++) {
		uint8_t *line = raw + (size_t)r * raw_stride;
		for (uint32_t x = 0; x < raw_w; x += 4u) {
			uint8_t *g = line + (size_t)(x >> 2) * 5u;
			uint8_t lsb = 0;
			for (uint32_t k = 0; k < 4u; k++) {
				uint32_t v = 140u + (((x + k) * 500u) / raw_w) + ((r * 220u) / raw_h);
				if (v > 980u) v = 980u;
				g[k] = (uint8_t)(v >> 2);
				lsb |= (uint8_t)((v & 3u) << (k * 2u));
			}
			g[4] = lsb;
		}
	}

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = raw_w;
	f.height = raw_h;
	f.stride = raw_stride;
	f.black = 64u;
	f.bayer = 0u; /* RGGB */
	f.gain = 2048u;
	f.gain_unity = 1024u;

	/* Warmup + measure GPU */
	double gpu_ms = 0.0;
	bool ok = isp_gpu_render_nv12(&isp, &f, raw, gy, y_stride, guv, uv_stride,
	    out_w, out_h, true, still, &gpu_ms);
	if (ok) {
		ok = isp_gpu_render_nv12(&isp, &f, raw, gy, y_stride, guv, uv_stride,
		    out_w, out_h, true, still, &gpu_ms);
	}

	/* Measure CPU single-call reference */
	uint64_t ct0 = now_us();
	if (still) {
		isp_render_still_nv12(&isp, &f, raw, cy, y_stride, cuv, uv_stride,
		    out_w, out_h, 0, out_h, true);
		isp_enhance_still_nv12(&isp, &f, cy, y_stride, cuv, uv_stride, out_w, out_h, true);
	} else {
		isp_render_nv12(&isp, &f, raw, cy, y_stride, cuv, uv_stride,
		    out_w, out_h, 0, out_h, true);
	}
	double cpu_ms = (double)(now_us() - ct0) / 1000.0;

	double y_mae = 0.0, uv_mae = 0.0;
	int y_max = 0, uv_max = 0;
	if (ok) {
		uint64_t ys = 0, uvs = 0;
		for (uint32_t r = 2; r + 2 < out_h; r++) {
			for (uint32_t x = 2; x + 2 < out_w; x++) {
				int d = abs((int)gy[(size_t)r * y_stride + x] - (int)cy[(size_t)r * y_stride + x]);
				ys += (uint64_t)d;
				if (d > y_max) y_max = d;
			}
		}
		for (uint32_t r = 2; r + 2 < out_h / 2u; r++) {
			for (uint32_t x = 2; x + 2 < out_w; x++) {
				int d = abs((int)guv[(size_t)r * uv_stride + x] - (int)cuv[(size_t)r * uv_stride + x]);
				uvs += (uint64_t)d;
				if (d > uv_max) uv_max = d;
			}
		}
		y_mae = (double)ys / (double)((uint64_t)(out_h - 4u) * (out_w - 4u));
		uv_mae = (double)uvs / (double)((uint64_t)(out_h / 2u - 4u) * (out_w - 4u));
	}

	free(raw); free(gy); free(guv); free(cy); free(cuv);
	int fail = (!ok || y_mae > 3.0 || uv_mae > 3.0);
	printf("%s [GPU-ISP %s]: ok=%d gpu=%.2fms cpu_1t=%.1fms speedup=%.1fx y_mae=%.2f(max=%d) uv_mae=%.2f(max=%d)\n",
	    fail ? "FAIL" : "PASS", label, ok ? 1 : 0, gpu_ms, cpu_ms,
	    gpu_ms > 0.01 ? cpu_ms / gpu_ms : 0.0, y_mae, y_max, uv_mae, uv_max);
	return fail;
}

static void
print_iris_stats(const char *tag)
{
	char raw[512];
	size_t sz = sizeof(raw) - 1u;
	memset(raw, 0, sizeof(raw));
	if (sysctlbyname("hw.nx789j_iris_stats", raw, &sz, NULL, 0) == 0) {
		printf("  [%s] hw.nx789j_iris_stats: %s\n", tag, raw);
	}
}

static int
run_vt_spec_coexistence_check(void)
{
	/* Verify EnableHardwareAcceleratedVideoEncoder=false routes away from Iris to SW (VCPHEVC). */
	const void *sw_k[1] = { CFSTR("EnableHardwareAcceleratedVideoEncoder") };
	const void *sw_v[1] = { kCFBooleanFalse };
	CFDictionaryRef sw_spec = CFDictionaryCreate(kCFAllocatorDefault, sw_k, sw_v, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	VTCompressionSessionRef sw_sess = NULL;
	OSStatus sw_st = VTCompressionSessionCreate(kCFAllocatorDefault, 1920, 1080,
	    kCMVideoCodecType_HEVC, sw_spec, NULL, kCFAllocatorDefault, NULL, NULL, &sw_sess);
	if (sw_spec != NULL) CFRelease(sw_spec);

	bool sw_ok = true;
	char sw_eid[96] = "<none>";
	if (sw_st == noErr && sw_sess != NULL) {
		CFStringRef cf_eid = NULL;
		if (VTSessionCopyProperty(sw_sess, CFSTR("EncoderID"), kCFAllocatorDefault, &cf_eid) == noErr &&
		    cf_eid != NULL) {
			if (CFGetTypeID(cf_eid) == CFStringGetTypeID()) {
				(void)CFStringGetCString(cf_eid, sw_eid, sizeof(sw_eid), kCFStringEncodingUTF8);
			}
			CFRelease(cf_eid);
		}
		if (strstr(sw_eid, "iris") != NULL) {
			sw_ok = false;
		}
		VTCompressionSessionInvalidate(sw_sess);
		CFRelease(sw_sess);
	}
	printf("%s [VT spec-coexist]: sw_opt_out_st=%d sw_eid=%s\n",
	    sw_ok ? "PASS" : "FAIL", (int)sw_st, sw_eid);
	return sw_ok ? 0 : 1;
}

int
main(int argc, char **argv)
{
	bool do_ioctl = true, do_vt = true, do_p010_only = false, do_gpu = true, allow_direct = false;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--ioctl") == 0) { do_vt = false; do_gpu = false; }
		else if (strcmp(argv[i], "--vt") == 0) { do_ioctl = false; do_gpu = false; }
		else if (strcmp(argv[i], "--p010") == 0) { do_ioctl = false; do_gpu = false; do_p010_only = true; }
		else if (strcmp(argv[i], "--gpu-isp") == 0) { do_ioctl = false; do_vt = false; }
		else if (strcmp(argv[i], "--direct") == 0) { allow_direct = true; }
	}

	int failures = 0;
	print_iris_stats("before");

	if (do_ioctl) {
		int fd = open("/dev/redwood-iris", O_RDWR);
		if (fd < 0) {
			printf("FAIL: open /dev/redwood-iris errno=%d\n", errno);
			return 1;
		}
		struct iris_device_info info;
		memset(&info, 0, sizeof(info));
		if (ioctl(fd, IRIS_IOC_GET_INFO, &info) != 0) {
			printf("FAIL: IRIS_IOC_GET_INFO errno=%d\n", errno);
			close(fd);
			return 1;
		}
		printf("INFO: ver=%u flags=0x%x codecs=0x%x max=%ux%u fw=%uB\n",
		    info.version, info.flags, info.codecs_mask,
		    info.max_width, info.max_height, info.fw_size);
		if ((info.flags & (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_ENCODER)) !=
		    (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_ENCODER)) {
			printf("FAIL: Iris encoder not ready (flags=0x%x)\n", info.flags);
			close(fd);
			return 1;
		}
		failures += run_ioctl_case(fd, "HEVC-1080p60",  IRIS_CODEC_HEVC, 1920, 1080, 60,  18000000, 30);
		failures += run_ioctl_case(fd, "HEVC-4K60",     IRIS_CODEC_HEVC, 3840, 2160, 60,  48000000, 20);
		failures += run_ioctl_case(fd, "HEVC-1080p120", IRIS_CODEC_HEVC, 1920, 1080, 120, 32000000, 30);
		failures += run_ioctl_case(fd, "HEVC-1080p240", IRIS_CODEC_HEVC, 1920, 1080, 240, 50000000, 30);
		failures += run_ioctl_case(fd, "H264-1080p60",  IRIS_CODEC_H264, 1920, 1080, 60,  20000000, 20);
		failures += run_ioctl_case(fd, "H264-4K60",     IRIS_CODEC_H264, 3840, 2160, 60,  65000000, 15);
		failures += run_ioctl_case(fd, "H264-1080p240", IRIS_CODEC_H264, 1920, 1080, 240, 70000000, 24);
		if ((info.flags & IRIS_INFO_HEVC_MAIN10) != 0u) {
			failures += run_ioctl_case_p010(fd, "HEVC-Main10-1080p60-HLG", 1920, 1080, 60, 22500000, 20,
			    IRIS_COLOR_SPACE_BT2020_HLG);
			failures += run_ioctl_case_p010(fd, "HEVC-Main10-4K60-HLG",    3840, 2160, 60, 60000000, 15,
			    IRIS_COLOR_SPACE_BT2020_HLG);
			failures += run_ioctl_case_p010(fd, "HEVC-Main10-4K30-PQ",     3840, 2160, 30, 52000000, 15,
			    IRIS_COLOR_SPACE_BT2020_PQ);
		}
		close(fd);
	}

	if (do_vt) {
		if (allow_direct) {
			void *h = dlopen("/redwood/lib/libredwood-vt.dylib", RTLD_LOCAL);
			if (h != NULL) {
				void (*reg_enc)(void) = (void (*)(void))dlsym(h, "HEVCH9EncoderRegister");
				if (reg_enc != NULL) {
					reg_enc();
				}
			}
		}
		if (!do_p010_only) {
			failures += run_vt_spec_coexistence_check();
			failures += run_vt_case("HEVC-1080p60",       kCMVideoCodecType_HEVC, 1920, 1080, 60,  18000000, 30);
			failures += run_vt_case("HEVC-4K60",          kCMVideoCodecType_HEVC, 3840, 2160, 60,  48000000, 15);
			failures += run_vt_case("HEVC-1080p240",      kCMVideoCodecType_HEVC, 1920, 1080, 240, 50000000, 24);
			failures += run_vt_case("HEVC-Portrait-1216", kCMVideoCodecType_HEVC, 1216, 2688, 60,  22000000, 12);
			failures += run_vt_case("H264-1080p60",       kCMVideoCodecType_H264, 1920, 1080, 60,  20000000, 20);
			failures += run_vt_case("H264-4K60",          kCMVideoCodecType_H264, 3840, 2160, 60,  65000000, 12);
		}
		failures += run_vt_p010_case("HEVC-Main10-1080p60-HLG",    1920, 1080, 60, 22500000, 16, false, false, false, false);
		failures += run_vt_p010_case("HEVC-Main10-4K60-HLG",       3840, 2160, 60, 60000000, 12, false, false, true,  false);
		failures += run_vt_p010_case("HEVC-Main10-4K30-PQ",        3840, 2160, 30, 52000000, 12, true,  false, false, false);
		failures += run_vt_p010_case("HEVC-Main10-1080p60-PQ-CVB", 1920, 1080, 60, 24000000, 12, true,  true,  false, true);
	}

	if (do_gpu) {
		failures += run_gpu_isp_case("Preview-1080p", 4096, 3072, 1920, 1080, false);
		failures += run_gpu_isp_case("Still-12.2MP",  4096, 3072, 4032, 3024, true);
		isp_gpu_shutdown();
	}

	print_iris_stats("after");
	printf("=== iris_enc_test DONE: %s (failures=%d) ===\n",
	    failures == 0 ? "ALL PASS" : "FAILED", failures);
	return failures == 0 ? 0 : 1;
}
