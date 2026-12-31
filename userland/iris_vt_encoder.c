// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * iOS 26 VideoToolbox hardware video encoder plugin for SM8750 Iris VPU v3.5 (/dev/redwood-iris).
 *
 * Registers 'hvc1' (HEVC) and 'avc1' (H.264) hardware encoders via VTRegisterVideoEncoderWithInfo
 * with hardware rating above software VCPHEVC, while leaving VCPHEVC registered as fallback for
 * still HEIC (> 4096x2160, e.g. 4032x3024) or 10-bit profiles.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifdef IRIS_VT_HOST_TEST
#include "nx789j_iris.h"
#else
#include <sys/sysctl.h>
#include <mach/mach_time.h>
#include <dlfcn.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>
#include "../patches/xnu-12377/added/bsd/sys/nx789j_iris.h"
#endif

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define IRIS_PAC_DA(disc) __ptrauth(ptrauth_key_asda, 1, disc)
#define IRIS_PAC_IA(disc) __ptrauth(ptrauth_key_asia, 1, disc)
#else
#define IRIS_PAC_DA(disc)
#define IRIS_PAC_IA(disc)
#endif

#ifndef paramErr
#define paramErr                        ((OSStatus)-50)
#endif
#ifndef memFullErr
#define memFullErr                      ((OSStatus)-108)
#endif
#ifndef kVTPropertyNotSupportedErr
#define kVTPropertyNotSupportedErr      ((OSStatus)-12900)
#endif
#ifndef kVTVideoEncoderMalfunctionErr
#define kVTVideoEncoderMalfunctionErr   ((OSStatus)-12904)
#endif
#ifndef kVTCouldNotFindVideoEncoderErr
#define kVTCouldNotFindVideoEncoderErr  ((OSStatus)-12908)
#endif
#ifndef kVTVideoEncoderNotAvailableNowErr
#define kVTVideoEncoderNotAvailableNowErr ((OSStatus)-12915)
#endif
#define IRIS_CM_PROP_NOT_FOUND          ((OSStatus)-12784)

#define IRIS_VT_ENC_PENDING_MAX         16u
#define IRIS_VT_ENC_BITSTREAM_CAP       (4u * 1024u * 1024u)
#define IRIS_VT_ENC_MAX_PLANE_STRIDE    65536u
#define IRIS_VT_ENC_PS_MAX              8u
#define IRIS_VT_ENC_PS_BUF_CAP          4096u
/*
 * Canonical Apple AVE hardware encoder IDs (matching 23G90 H264H9.videoencoder &
 * H9.videoencoder, which fail AVE_UC_Verify() == -1005 on NX789J and never register).
 * VideoProcessing.framework (VCP / FaceTime avconferenced) explicitly pins
 * kVTVideoEncoderSpecification_EncoderID to these exact strings; keep legacy
 * Redwood IDs accepted in iris_enc_spec_allows_hw() for backward compatibility.
 */
#define IRIS_VT_ENC_ID_H264_CANONICAL   CFSTR("com.apple.videotoolbox.videoencoder.h264")
#define IRIS_VT_ENC_ID_HEVC_CANONICAL   CFSTR("com.apple.videotoolbox.videoencoder.hevc")
#define IRIS_VT_ENC_ID_H264_LEGACY      CFSTR("com.redwood.videotoolbox.videoencoder.iris.avc")
#define IRIS_VT_ENC_ID_HEVC_LEGACY      CFSTR("com.redwood.videotoolbox.videoencoder.iris.hevc")
#ifdef IRIS_VT_HOST_TEST
#define IRIS_ENC_PB_ALIGN_KEY           CFSTR("BytesPerRowAlignment")
#else
#define IRIS_ENC_PB_ALIGN_KEY           kCVPixelBufferBytesPerRowAlignmentKey
#endif

#ifndef IRIS_VT_HOST_TEST
typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;

extern CFTypeID VTVideoEncoderGetClassID(void);
extern OSStatus CMDerivedObjectCreate(CFAllocatorRef allocator, const void *vtable,
    CFTypeID classID, CFTypeRef *outObject);
extern void *CMBaseObjectGetDerivedStorage(CFTypeRef obj);
extern OSStatus VTRegisterVideoEncoderWithInfo(CMVideoCodecType codecType,
    CFDictionaryRef encoderInfo,
    OSStatus (*createInstance)(CMVideoCodecType codecType, CFAllocatorRef allocator,
        CFTypeRef *outEncoder));
extern OSStatus VTEncoderSessionSetPixelBufferAttributes(VTEncoderSessionRef session,
    CFDictionaryRef attributes);
extern OSStatus VTEncoderSessionCreateVideoFormatDescription(VTEncoderSessionRef session,
    CMVideoCodecType codecType, int32_t width, int32_t height,
    CFDictionaryRef extensions, CMFormatDescriptionRef *outFormatDescription);
extern OSStatus VTEncoderSessionEmitEncodedFrame(VTEncoderSessionRef session,
    VTEncodeFrameRef frameRef, OSStatus status, VTEncodeInfoFlags infoFlags,
    CMSampleBufferRef sampleBuffer);

static int
iris_enc_sys_open(const char *path, int flags)
{
	return open(path, flags);
}

static int
iris_enc_sys_close(int fd)
{
	return close(fd);
}

static int
iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg)
{
	return ioctl(fd, cmd, arg);
}

static inline uint64_t iris_enc_ticks_to_us_safe(uint64_t ticks, uint32_t numer, uint32_t denom);

static mach_timebase_info_data_t g_iris_enc_tb;
static pthread_once_t g_iris_enc_tb_once = PTHREAD_ONCE_INIT;

static void
iris_enc_init_tb(void)
{
	mach_timebase_info(&g_iris_enc_tb);
	if (g_iris_enc_tb.denom == 0u) {
		g_iris_enc_tb.numer = 1u;
		g_iris_enc_tb.denom = 1u;
	}
}

static uint64_t
iris_enc_now_us(void)
{
	(void)pthread_once(&g_iris_enc_tb_once, iris_enc_init_tb);
	return iris_enc_ticks_to_us_safe(mach_absolute_time(),
	    g_iris_enc_tb.numer, g_iris_enc_tb.denom);
}
#endif /* !IRIS_VT_HOST_TEST */

static void
iris_enc_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1u;
		ssize_t nw = write(STDERR_FILENO, line, len);
		(void)nw;
	}
}

/*
 * Check whether dimensions are supported by SM8750 Iris video encoder.
 * Accepts landscape & portrait video up to 4K DCI pixel budget (e.g. 3840x2160, 2160x3840,
 * 1216x2688 replayd) while rejecting 12.2MP HEIC stills (4032x3024 / 3024x4032) -> VCPHEVC.
 */
static bool
iris_enc_dims_supported(int32_t width, int32_t height)
{
	if (width < 64 || height < 64) {
		return false;
	}
	if ((width & 1) != 0 || (height & 1) != 0) {
		return false;
	}
	if (width > 4096 || height > 4096) {
		return false;
	}
	if ((uint64_t)width * (uint64_t)height > 4096ULL * 2160ULL) {
		return false;
	}
	return true;
}

/*
 * Annex-B bitstream splitter -> 4-byte length-prefixed HVCC/AVCC payload + extracted parameter sets.
 * Strips VPS(32)/SPS(33)/PPS(34)/AUD(35) for HEVC and SPS(7)/PPS(8)/AUD(9) for H.264 from the
 * sample payload while storing parameter set slices for CMVideoFormatDescription creation.
 */
struct iris_nal_parse_result {
	uint8_t         ps_buf[IRIS_VT_ENC_PS_BUF_CAP];
	size_t          ps_used;
	const uint8_t  *ps_ptrs[IRIS_VT_ENC_PS_MAX];
	size_t          ps_lens[IRIS_VT_ENC_PS_MAX];
	size_t          ps_count;
	bool            has_vps;
	bool            has_sps;
	bool            has_pps;
	bool            is_keyframe;
	size_t          payload_len;
	size_t          vcl_nal_count;
};

static size_t
iris_find_start_code(const uint8_t *buf, size_t len, size_t pos, size_t *out_sc_len)
{
	while (pos + 3u <= len) {
		const uint8_t *z = (const uint8_t *)memchr(buf + pos, 0x00, len - pos - 2u);
		if (z == NULL) {
			break;
		}
		pos = (size_t)(z - buf);
		if (buf[pos + 1u] == 0x00) {
			if (buf[pos + 2u] == 0x01) {
				*out_sc_len = 3u;
				return pos;
			}
			if (pos + 4u <= len && buf[pos + 2u] == 0x00 && buf[pos + 3u] == 0x01) {
				*out_sc_len = 4u;
				return pos;
			}
		}
		pos++;
	}
	*out_sc_len = 0;
	return len;
}

static bool
iris_annexb_to_avcc_hvcc(const uint8_t *src, size_t src_len, uint32_t iris_codec,
    uint8_t *dst, size_t dst_cap, struct iris_nal_parse_result *res)
{
	if (src == NULL || src_len < 4u || dst == NULL || res == NULL) {
		return false;
	}
	memset(res, 0, sizeof(*res));

	size_t sc_len = 0;
	size_t pos = iris_find_start_code(src, src_len, 0, &sc_len);
	if (pos >= src_len || sc_len == 0) {
		return false;
	}

	size_t out_off = 0;
	while (pos < src_len) {
		size_t nal_start = pos + sc_len;
		if (nal_start >= src_len) {
			break;
		}
		size_t next_sc_len = 0;
		size_t next_pos = iris_find_start_code(src, src_len, nal_start, &next_sc_len);
		size_t nal_end = next_pos;
		/* Trim trailing zero padding before a 3-byte start code if any */
		while (nal_end > nal_start && src[nal_end - 1u] == 0x00 &&
		    next_pos < src_len && next_sc_len == 3u) {
			nal_end--;
		}
		size_t nal_len = nal_end - nal_start;
		if (nal_len > 0) {
			const uint8_t *nal = src + nal_start;
			bool is_ps = false;
			bool is_skip = false;

			if (iris_codec == IRIS_CODEC_HEVC) {
				uint8_t ntype = (uint8_t)((nal[0] >> 1) & 0x3fu);
				if (ntype == 32u) {
					is_ps = true;
					res->has_vps = true;
				} else if (ntype == 33u) {
					is_ps = true;
					res->has_sps = true;
				} else if (ntype == 34u) {
					is_ps = true;
					res->has_pps = true;
				} else if (ntype == 35u || ntype == 38u) {
					is_skip = true; /* AUD / Filler */
				} else if (ntype >= 16u && ntype <= 21u) {
					res->is_keyframe = true; /* BLA / IDR / CRA */
					res->vcl_nal_count++;
				} else if (ntype <= 31u) {
					res->vcl_nal_count++;
				}
			} else {
				uint8_t ntype = (uint8_t)(nal[0] & 0x1fu);
				if (ntype == 7u) {
					is_ps = true;
					res->has_sps = true;
				} else if (ntype == 8u) {
					is_ps = true;
					res->has_pps = true;
				} else if (ntype == 9u || ntype == 12u) {
					is_skip = true; /* AUD / Filler */
				} else if (ntype == 5u) {
					res->is_keyframe = true; /* IDR */
					res->vcl_nal_count++;
				} else if (ntype >= 1u && ntype <= 4u) {
					res->vcl_nal_count++;
				}
			}

			if (is_ps) {
				if (res->ps_count < IRIS_VT_ENC_PS_MAX &&
				    res->ps_used + nal_len <= IRIS_VT_ENC_PS_BUF_CAP) {
					uint8_t *ps_dst = res->ps_buf + res->ps_used;
					memcpy(ps_dst, nal, nal_len);
					res->ps_ptrs[res->ps_count] = ps_dst;
					res->ps_lens[res->ps_count] = nal_len;
					res->ps_count++;
					res->ps_used += nal_len;
				}
			} else if (!is_skip) {
				if (out_off + 4u + nal_len > dst_cap) {
					return false;
				}
				uint32_t n32 = (uint32_t)nal_len;
				dst[out_off + 0u] = (uint8_t)((n32 >> 24) & 0xffu);
				dst[out_off + 1u] = (uint8_t)((n32 >> 16) & 0xffu);
				dst[out_off + 2u] = (uint8_t)((n32 >> 8) & 0xffu);
				dst[out_off + 3u] = (uint8_t)(n32 & 0xffu);
				memcpy(dst + out_off + 4u, nal, nal_len);
				out_off += 4u + nal_len;
			}
		}
		pos = next_pos;
		sc_len = next_sc_len;
	}

	res->payload_len = out_off;
	return out_off > 0;
}

/*
 * Default bitrate ladder aligned with Apple Camera.app / SM8750 Iris VPU v3.5 across
 * 30/60/120/240fps (720p, 1080p, 4K) for both 8-bit & 10-bit HEVC Main10 and H.264.
 */
static uint32_t
iris_enc_default_bitrate_ex(uint32_t w, uint32_t h, uint32_t fps, uint32_t codec, bool is_10bit)
{
	uint64_t pixels = (uint64_t)w * (uint64_t)h;
	uint32_t base;
	if (pixels >= 3840ULL * 2160ULL) {
		base = (codec == IRIS_CODEC_HEVC) ? 32000000u : 45000000u;
	} else if (pixels >= 1920ULL * 1080ULL) {
		base = (codec == IRIS_CODEC_HEVC) ? 14000000u : 20000000u;
	} else {
		base = (codec == IRIS_CODEC_HEVC) ? 6000000u : 9000000u;
	}
	if (fps >= 180u) {
		/* 240fps Slo-Mo: 1080p240 -> 49M HEVC / 70M H.264; 720p240 -> 21M HEVC / 31.5M H.264 */
		base = (uint32_t)(((uint64_t)base * 7u) / 2u);
	} else if (fps >= 100u) {
		/* 120fps Slo-Mo: 1080p120 -> 30.8M HEVC / 44M H.264; 4K120 -> 70.4M HEVC / 99M H.264 */
		base = (uint32_t)(((uint64_t)base * 11u) / 5u);
	} else if (fps >= 50u) {
		/* 60fps Video: 4K60 -> 48M HEVC / 67.5M H.264; 1080p60 -> 21M HEVC / 30M H.264 */
		base = (uint32_t)(((uint64_t)base * 3u) / 2u);
	}
	if (is_10bit && codec == IRIS_CODEC_HEVC) {
		/* 10-bit HDR10/HLG Main10 +25% bitrate uplift for highlight roll-off preservation */
		base = (uint32_t)(((uint64_t)base * 5u) / 4u);
	}
	if (base < 200000u) {
		base = 200000u;
	}
	if (base > 120000000u) {
		base = 120000000u;
	}
	return base;
}

static uint32_t
iris_enc_default_bitrate(uint32_t w, uint32_t h, uint32_t fps, uint32_t codec)
{
	return iris_enc_default_bitrate_ex(w, h, fps, codec, false);
}

/* Map CoreVideo/VideoToolbox colorimetry string names into IRIS_COLOR_SPACE_* enum (host-testable). */
static uint32_t
iris_enc_color_space_from_names(const char *primaries, const char *transfer, const char *matrix)
{
	if (transfer != NULL) {
		if (strstr(transfer, "2084") != NULL || strstr(transfer, "PQ") != NULL) {
			return IRIS_COLOR_SPACE_BT2020_PQ;
		}
		if (strstr(transfer, "HLG") != NULL || strstr(transfer, "2100") != NULL ||
		    strstr(transfer, "STD_B67") != NULL || strstr(transfer, "B67") != NULL) {
			return IRIS_COLOR_SPACE_BT2020_HLG;
		}
	}
	if ((primaries != NULL && strstr(primaries, "2020") != NULL) ||
	    (matrix != NULL && strstr(matrix, "2020") != NULL)) {
		return IRIS_COLOR_SPACE_BT2020_HLG;
	}
	if (primaries != NULL && strstr(primaries, "P3") != NULL) {
		return IRIS_COLOR_SPACE_P3_D65;
	}
	if ((primaries != NULL && (strstr(primaries, "SMPTE_C") != NULL || strstr(primaries, "EBU_3213") != NULL)) ||
	    (matrix != NULL && strstr(matrix, "601") != NULL &&
	     (primaries == NULL || strstr(primaries, "709") == NULL))) {
		return IRIS_COLOR_SPACE_BT601;
	}
	return IRIS_COLOR_SPACE_BT709;
}

/* REDWOOD_IRIS_W17_VUI_ENC_CORE_BEGIN */
/*
 * Exact ITU-T H.273 CICP resolver for CoreVideo/VideoToolbox colorimetry names (pure C11):
 *   - Preserves Display P3 ('P3_D65' = 12) + BT.709/sRGB/BT.601 matrix combinations without
 *     ever misclassifying 10-bit Display P3 as BT.2020 HLG.
 *   - Produces canonical non-zero (primaries, transfer, matrix) matching HFI_PROP_SIGNAL_COLOR_INFO
 *     and CoreMedia CMFormatDescription extensions so VUI and MP4/MOV colr atoms stay 100% aligned.
 */
static inline void
iris_enc_resolve_cicp_from_names(const char *primaries, const char *transfer, const char *matrix,
    bool is_10bit, uint32_t *out_cs, uint8_t *out_prim, uint8_t *out_xfer, uint8_t *out_mat)
{
	uint8_t p = 0u, t = 0u, m = 0u;

	if (primaries != NULL) {
		if (strstr(primaries, "2020") != NULL) p = 9u;
		else if (strstr(primaries, "P3_D65") != NULL) p = 12u;
		else if (strstr(primaries, "DCI_P3") != NULL) p = 11u;
		else if (strstr(primaries, "P3") != NULL) p = 12u;
		else if (strstr(primaries, "709") != NULL) p = 1u;
		else if (strstr(primaries, "EBU_3213") != NULL) p = 5u;
		else if (strstr(primaries, "SMPTE_C") != NULL) p = 6u;
	}
	if (transfer != NULL) {
		if (strstr(transfer, "2084") != NULL || strstr(transfer, "PQ") != NULL) t = 16u;
		else if (strstr(transfer, "HLG") != NULL || strstr(transfer, "2100") != NULL ||
		    strstr(transfer, "STD_B67") != NULL || strstr(transfer, "B67") != NULL) t = 18u;
		else if (strstr(transfer, "sRGB") != NULL || strstr(transfer, "SRGB") != NULL) t = 13u;
		else if (strstr(transfer, "Linear") != NULL) t = 8u;
		else if (strstr(transfer, "240M") != NULL) t = 7u;
		else if (strstr(transfer, "2020") != NULL) t = 14u;
		else if (strstr(transfer, "709") != NULL) t = 1u;
	}
	if (matrix != NULL) {
		if (strstr(matrix, "2020") != NULL) m = 9u;
		else if (strstr(matrix, "601") != NULL) m = 6u;
		else if (strstr(matrix, "240M") != NULL) m = 7u;
		else if (strstr(matrix, "709") != NULL) m = 1u;
	}

	uint32_t cs = iris_enc_color_space_from_names(primaries, transfer, matrix);
	if (is_10bit && p == 0u && t == 0u && m == 0u) {
		cs = IRIS_COLOR_SPACE_BT2020_HLG;
	}

	if (cs == IRIS_COLOR_SPACE_BT2020_PQ) {
		if (p == 0u) p = 9u;
		if (t == 0u) t = 16u;
		if (m == 0u) m = 9u;
	} else if (cs == IRIS_COLOR_SPACE_BT2020_HLG) {
		if (p == 0u) p = 9u;
		if (t == 0u) t = 18u;
		if (m == 0u) m = 9u;
	} else if (cs == IRIS_COLOR_SPACE_P3_D65) {
		if (p == 0u) p = 12u;
		if (t == 0u) t = 1u;
		if (m == 0u) m = 1u;
	} else if (cs == IRIS_COLOR_SPACE_BT601) {
		if (p == 0u) p = 6u;
		if (t == 0u) t = 1u;
		if (m == 0u) m = 6u;
	} else {
		if (p == 0u) p = 1u;
		if (t == 0u) t = 1u;
		if (m == 0u) m = 1u;
	}

	if (out_cs != NULL) *out_cs = cs;
	if (out_prim != NULL) *out_prim = p;
	if (out_xfer != NULL) *out_xfer = t;
	if (out_mat != NULL) *out_mat = m;
}
/* REDWOOD_IRIS_W17_VUI_ENC_CORE_END */

/* REDWOOD_IRIS_W17_ENC_CORE_BEGIN */
/*
 * Wave 17 Iris VPU Encoder Hardening Core (portable C11, zero heap allocations):
 *   - Overflow-safe mach timebase ticks -> microseconds conversion
 *   - SMPTE ST 2086 (mdcv=24B) & CTA 861.3 (clli=4B) HDR10 payload validators
 *   - Terminal kernel transport errno classifier (forces immediate CLOSE_SESSION + close(fd)
 *     so dma_live=0 and rpmh_active=0 on fatal fault / broken device)
 *   - Strict output PTS/DTS monotonicity & B-frame order guard (DTS <= PTS; prevents
 *     duplicate or backwards PTS from aborting AVAssetWriter or corrupting MP4 stts/ctts)
 */
#define IRIS_W17_HDR_MDCV_BYTES  24u
#define IRIS_W17_HDR_CLLI_BYTES  4u

static inline uint64_t
iris_enc_ticks_to_us_safe(uint64_t ticks, uint32_t numer, uint32_t denom)
{
	uint64_t n = numer != 0u ? (uint64_t)numer : 1ULL;
	uint64_t d = denom != 0u ? (uint64_t)denom : 1ULL;
	uint64_t q = ticks / d;
	uint64_t r = ticks % d;
	uint64_t ns = (q > UINT64_MAX / n) ? UINT64_MAX : (q * n);
	uint64_t rem_ns = (r > UINT64_MAX / n) ? (UINT64_MAX / d) : ((r * n) / d);
	if (ns <= UINT64_MAX - rem_ns) {
		ns += rem_ns;
	} else {
		ns = UINT64_MAX;
	}
	return ns / 1000ULL;
}

static inline bool
iris_enc_hdr_mdcv_len_valid(size_t len)
{
	return len == IRIS_W17_HDR_MDCV_BYTES;
}

static inline bool
iris_enc_hdr_clli_len_valid(size_t len)
{
	return len == IRIS_W17_HDR_CLLI_BYTES;
}

static inline bool
iris_enc_errno_is_terminal(int err)
{
	return err == EBADF || err == ENODEV || err == ENXIO || err == EPIPE || err == ESHUTDOWN;
}

struct iris_enc_pts_guard {
	bool     have_last;
	bool     have_last_dts;
	int64_t  last_pts_ns;
	int64_t  last_dts_ns;
	int64_t  last_pts_val;
	int32_t  last_pts_scale;
	uint64_t frames_checked;
	uint64_t pts_clamps;
	uint64_t dts_violations;
};

static inline void
iris_enc_pts_guard_init(struct iris_enc_pts_guard *g)
{
	if (g != NULL) {
		memset(g, 0, sizeof(*g));
	}
}

static inline bool
iris_enc_time_to_ns_i64(int64_t val, int32_t scale, int64_t *out_ns)
{
	if (out_ns == NULL || scale <= 0) {
		return false;
	}
	int64_t s = (int64_t)scale;
	int64_t q = val / s;
	int64_t r = val % s;
	const int64_t k_ns = 1000000000LL;
	if (q > INT64_MAX / k_ns || q < INT64_MIN / k_ns) {
		return false;
	}
	int64_t base = q * k_ns;
	int64_t frac = (r * k_ns) / s;
	if ((frac > 0 && base > INT64_MAX - frac) || (frac < 0 && base < INT64_MIN - frac)) {
		return false;
	}
	*out_ns = base + frac;
	return true;
}

/*
 * Validate & guard output PTS/DTS monotonicity.
 * When !allow_reordering (Iris low-latency IPPP, DTS == PTS): clamps duplicate or backwards
 * PTS forward by >= 1 timescale tick (in the caller's timescale) so AVAssetWriter never aborts.
 * When allow_reordering (B-frame streams): enforces strictly monotonic DTS and DTS <= PTS.
 */
static inline bool
iris_enc_pts_guard_step(struct iris_enc_pts_guard *g, bool allow_reordering,
    bool pts_valid, int64_t *pts_val_io, int32_t *pts_scale_io,
    bool dts_valid, int64_t dts_val, int32_t dts_scale,
    bool *clamped_out, bool *dts_bad_out)
{
	if (clamped_out != NULL) *clamped_out = false;
	if (dts_bad_out != NULL) *dts_bad_out = false;
	if (g == NULL || !pts_valid || pts_val_io == NULL || pts_scale_io == NULL || *pts_scale_io <= 0) {
		return false;
	}
	int64_t pts_ns = 0;
	if (!iris_enc_time_to_ns_i64(*pts_val_io, *pts_scale_io, &pts_ns)) {
		return false;
	}
	bool clamped = false;
	bool dts_bad = false;

	if (dts_valid) {
		int64_t dts_ns = 0;
		if (!iris_enc_time_to_ns_i64(dts_val, dts_scale, &dts_ns) || dts_ns > pts_ns) {
			dts_bad = true;
			g->dts_violations++;
		} else if (g->have_last_dts && dts_ns <= g->last_dts_ns) {
			dts_bad = true;
			g->dts_violations++;
		} else {
			g->last_dts_ns = dts_ns;
			g->have_last_dts = true;
		}
	}

	if (!allow_reordering) {
		if (g->have_last && pts_ns <= g->last_pts_ns) {
			clamped = true;
			g->pts_clamps++;
			if (*pts_scale_io == g->last_pts_scale && g->last_pts_val < INT64_MAX) {
				*pts_val_io = g->last_pts_val + 1LL;
				(void)iris_enc_time_to_ns_i64(*pts_val_io, *pts_scale_io, &pts_ns);
			} else {
				/* Advance by at least 1 tick in caller timescale past last_pts_ns */
				int64_t target_ns = (g->last_pts_ns < INT64_MAX - 1000LL)
				    ? (g->last_pts_ns + 1000LL) : INT64_MAX;
				int64_t sec = target_ns / 1000000000LL;
				int64_t rem = target_ns % 1000000000LL;
				int64_t s = (int64_t)(*pts_scale_io);
				int64_t nv;
				if (sec > INT64_MAX / s || sec < INT64_MIN / s) {
					nv = (sec > 0) ? INT64_MAX : INT64_MIN;
				} else {
					int64_t base_v = sec * s;
					int64_t frac_v = (s <= 1000000000LL)
					    ? ((rem >= 0) ? ((rem * s + 999999999LL) / 1000000000LL)
					                  : ((rem * s) / 1000000000LL))
					    : (int64_t)(((double)rem * (double)s) / 1e9);
					if (frac_v > 0 && base_v > INT64_MAX - frac_v) {
						nv = INT64_MAX;
					} else if (frac_v < 0 && base_v < INT64_MIN - frac_v) {
						nv = INT64_MIN;
					} else {
						nv = base_v + frac_v;
					}
				}
				int64_t check_ns = 0;
				while (iris_enc_time_to_ns_i64(nv, *pts_scale_io, &check_ns) &&
				    check_ns <= g->last_pts_ns && nv < INT64_MAX) {
					nv++;
				}
				*pts_val_io = nv;
				(void)iris_enc_time_to_ns_i64(*pts_val_io, *pts_scale_io, &pts_ns);
			}
		}
		if (!dts_valid) {
			g->last_dts_ns = pts_ns;
			g->have_last_dts = true;
		}
	}

	g->last_pts_ns = pts_ns;
	g->last_pts_val = *pts_val_io;
	g->last_pts_scale = *pts_scale_io;
	g->have_last = true;
	g->frames_checked++;
	if (clamped_out != NULL) *clamped_out = clamped;
	if (dts_bad_out != NULL) *dts_bad_out = dts_bad;
	return true;
}
/* REDWOOD_IRIS_W17_ENC_CORE_END */

/* Convert CoreMedia/VT DataRateLimits pair (bytes, duration_sec) into clamped bps (0 if invalid). */
static uint32_t
iris_enc_compute_data_rate_bps(double bytes, double duration_sec)
{
	if (!(bytes > 0.0 && bytes < 1e15) || !(duration_sec > 0.0 && duration_sec < 1e9)) {
		return 0u;
	}
	double bps = (bytes * 8.0) / duration_sec;
	if (!(bps > 0.0 && bps < 1e18)) {
		return 0u;
	}
	if (bps < 200000.0) {
		bps = 200000.0;
	}
	if (bps > 120000000.0) {
		bps = 120000000.0;
	}
	return (uint32_t)(bps + 0.5);
}

/* Compute GOP length in frames from explicit MaxKeyFrameInterval, duration, and target FPS. */
static uint32_t
iris_enc_compute_gop_frames(uint32_t explicit_gop, double gop_duration_sec, uint32_t fps)
{
	uint32_t f = fps < 1u ? 30u : (fps > 240u ? 240u : fps);
	uint32_t gop = explicit_gop;
	if (gop == 0u && gop_duration_sec > 0.0) {
		double g = gop_duration_sec * (double)f;
		if (g < 1.0) g = 1.0;
		if (g > 600.0) g = 600.0;
		gop = (uint32_t)(g + 0.5);
	}
	if (gop == 0u) {
		gop = f; /* 1-second IDR cadence across 30/60/120/240fps */
	}
	if (gop > 600u) {
		gop = 600u;
	}
	return gop;
}

#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_ENC_LIFECYCLE_HOST_TEST)

/*
 * Verified against live iOS 26.6.2 (23G90) VCPHEVC.videocodec & AppleVideoEncoder __DATA_CONST:
 *   CMBaseClass (version=1) is 0x60 bytes (12 pointers, slots 0..11).
 *   VTVideoEncoderClass (version=3) is 0xB0 bytes (22 pointers, slots 0..21).
 * Leaving trailing version=3 slots unallocated causes VideoToolbox/CMPhoto to read adjacent
 * __DATA_CONST pointers past offset 0x50 and fault with OS_REASON_PAC_EXCEPTION (28 / 0x105).
 */
struct iris_cm_base_class {
	size_t version;
	size_t derived_storage_size;
	OSStatus (* IRIS_PAC_IA(0x201c) initialize)(CFTypeRef obj);
	OSStatus (* IRIS_PAC_IA(0x3af8) invalidate)(CFTypeRef obj);
	void (* IRIS_PAC_IA(0x5680) finalize)(CFTypeRef obj);
	CFStringRef (* IRIS_PAC_IA(0xf18e) copy_debug_description)(CFTypeRef obj);
	OSStatus (* IRIS_PAC_IA(0x9725) copy_property)(CFTypeRef obj, CFStringRef key,
	    CFAllocatorRef allocator, void *out_val);
	OSStatus (* IRIS_PAC_IA(0x2724) set_property)(CFTypeRef obj, CFStringRef key,
	    CFTypeRef val);
	Boolean (* IRIS_PAC_IA(0xd563) equal)(CFTypeRef a, CFTypeRef b);
	CFHashCode (* IRIS_PAC_IA(0x06e4) hash)(CFTypeRef obj);
	void *reserved_base[2]; /* slots 10..11 (0x50..0x58) -> total 0x60 bytes */
};
_Static_assert(sizeof(struct iris_cm_base_class) == 0x60u, "CMBaseClass size must be 0x60");

/*
 * Verified against live iOS 26.6.2 (23G90) VCPHEVC.videocodec & AppleVideoEncoder __DATA_CONST:
 *   vt[1] -> base_class (DA, addrDiv=1, div=0xb911)
 *   vt[2] -> derived_class (DA, addrDiv=1, div=0x076b)
 *   version=3 (slots 0..21 = 0xB0 bytes; slots 10..21 NULL for non-tile video encoder)
 */
struct iris_vt_encoder_class {
	size_t version;
	OSStatus (* IRIS_PAC_IA(0x6411) start_session)(CFTypeRef encoder,
	    VTEncoderSessionRef session, CMVideoDimensions dimensions,
	    CFDictionaryRef encoder_specification);
	OSStatus (* IRIS_PAC_IA(0x89f7) encode_frame)(CFTypeRef encoder,
	    VTEncodeFrameRef frame_ref, CVImageBufferRef image_buffer,
	    const CMTime *pts, const CMTime *duration,
	    CFDictionaryRef frame_properties, VTEncodeInfoFlags *info_flags_out);
	OSStatus (* IRIS_PAC_IA(0x434e) complete_frames)(CFTypeRef encoder,
	    const CMTime *until_pts);
	OSStatus (* IRIS_PAC_IA(0x78fe) copy_supported_properties)(CFTypeRef encoder,
	    CFDictionaryRef *out_props);
	OSStatus (* IRIS_PAC_IA(0xa71b) set_properties)(CFTypeRef encoder,
	    CFDictionaryRef property_dictionary);
	void (*slot_30)(void);
	OSStatus (* IRIS_PAC_IA(0x3929) prepare_to_encode_frames)(CFTypeRef encoder);
	void (* IRIS_PAC_IA(0x98e1) begin_pass)(void);
	void (* IRIS_PAC_IA(0xc952) end_pass)(void);
	void *reserved_v3[12]; /* slots 10..21 (0x50..0xa8) -> total 0xB0 bytes */
};
_Static_assert(sizeof(struct iris_vt_encoder_class) == 0xb0u, "VTVideoEncoderClass v3 size must be 0xB0");

struct iris_cm_enc_vtable {
	uintptr_t reserved;
	const struct iris_cm_base_class * IRIS_PAC_DA(0xb911) base_class;
	const struct iris_vt_encoder_class * IRIS_PAC_DA(0x076b) derived_class;
};

struct iris_enc_pending_frame {
	bool             in_use;
	uint64_t         tag;
	VTEncodeFrameRef frame_ref;
	CMTime           pts;
	CMTime           duration;
};

struct iris_vt_encoder {
	pthread_mutex_t  lock;
	pthread_cond_t   emit_done_cond;
	bool             lock_init;
	bool             cond_init;
	uint32_t         active_emits;
	CMVideoCodecType codec;
	uint32_t         iris_codec;
	int              fd;
	uint32_t         session_id;
	uint32_t         width;
	uint32_t         height;
	uint32_t         fps;
	uint32_t         bitrate_bps;
	uint32_t         data_rate_limit_bps;
	uint32_t         gop_frames;
	double           gop_duration_sec;
	uint32_t         rc_mode;
	uint32_t         color_full_range;
	uint32_t         color_space;       /* IRIS_COLOR_SPACE_* (BT709 / BT2020_HLG / BT2020_PQ / P3_D65 / BT601) */
	uint32_t         color_vui_packed;  /* Exact packed IRIS_COLOR_PACK_CICP sent to kernel HFI */
	uint8_t          cicp_primaries;
	uint8_t          cicp_transfer;
	uint8_t          cicp_matrix;
	bool             is_10bit;          /* true for 10-bit P010 ('x420'/'xf20') + HEVC Main10 */
	bool             real_time;
	bool             allow_reordering;
	bool             hw_opened;
	bool             invalidated;
	bool             ioctl_err_logged;
	VTEncoderSessionRef session;
	CMFormatDescriptionRef fmt_desc;
	CFStringRef      profile_level;
	CFStringRef      color_primaries;
	CFStringRef      transfer_function;
	CFStringRef      ycbcr_matrix;
	CFDataRef        mastering_display;
	CFDataRef        content_light_level;
	uint8_t          last_ps_blob[IRIS_VT_ENC_PS_BUF_CAP];
	size_t           last_ps_len;
	uint8_t         *annexb_buf;
	uint8_t         *avcc_buf;
	size_t           buf_cap;
	uint64_t         next_tag;
	struct iris_enc_pending_frame pending[IRIS_VT_ENC_PENDING_MAX];
	struct iris_enc_pts_guard pts_guard;
	/* Telemetry */
	uint64_t         frames_in;
	uint64_t         frames_out;
	uint64_t         total_hw_us;
	uint32_t         max_hw_us;
	uint64_t         first_frame_us;
	uint64_t         last_frame_us;
};

static bool
iris_enc_pending_push(struct iris_vt_encoder *enc, uint64_t tag, VTEncodeFrameRef frame_ref,
    const CMTime *pts, const CMTime *duration)
{
	for (uint32_t i = 0; i < IRIS_VT_ENC_PENDING_MAX; i++) {
		if (!enc->pending[i].in_use) {
			enc->pending[i].in_use = true;
			enc->pending[i].tag = tag;
			enc->pending[i].frame_ref = frame_ref;
			enc->pending[i].pts = pts != NULL ? *pts : kCMTimeInvalid;
			enc->pending[i].duration = duration != NULL ? *duration : kCMTimeInvalid;
			return true;
		}
	}
	return false;
}

static bool
iris_enc_pending_pop(struct iris_vt_encoder *enc, uint64_t tag, struct iris_enc_pending_frame *out)
{
	/* Prefer exact tag match */
	if (tag != 0) {
		for (uint32_t i = 0; i < IRIS_VT_ENC_PENDING_MAX; i++) {
			if (enc->pending[i].in_use && enc->pending[i].tag == tag) {
				*out = enc->pending[i];
				enc->pending[i].in_use = false;
				return true;
			}
		}
	}
	/* Fallback: oldest FIFO slot (smallest tag) */
	uint32_t best = IRIS_VT_ENC_PENDING_MAX;
	for (uint32_t i = 0; i < IRIS_VT_ENC_PENDING_MAX; i++) {
		if (enc->pending[i].in_use) {
			if (best == IRIS_VT_ENC_PENDING_MAX ||
			    enc->pending[i].tag < enc->pending[best].tag) {
				best = i;
			}
		}
	}
	if (best < IRIS_VT_ENC_PENDING_MAX) {
		*out = enc->pending[best];
		enc->pending[best].in_use = false;
		return true;
	}
	return false;
}

static uint32_t
iris_enc_pending_count(const struct iris_vt_encoder *enc)
{
	uint32_t n = 0u;
	for (uint32_t i = 0; i < IRIS_VT_ENC_PENDING_MAX; i++) {
		if (enc->pending[i].in_use) {
			n++;
		}
	}
	return n;
}

static bool
iris_enc_pending_any(const struct iris_vt_encoder *enc)
{
	return iris_enc_pending_count(enc) > 0u;
}

static uint32_t
iris_enc_pending_take_all_locked(struct iris_vt_encoder *enc,
    VTEncodeFrameRef out_refs[IRIS_VT_ENC_PENDING_MAX])
{
	uint32_t count = 0;

	for (uint32_t i = 0; i < IRIS_VT_ENC_PENDING_MAX; i++) {
		if (!enc->pending[i].in_use) {
			continue;
		}
		VTEncodeFrameRef ref = enc->pending[i].frame_ref;
		enc->pending[i].in_use = false;
		if (ref != NULL) {
			out_refs[count++] = ref;
		}
	}
	return count;
}

/*
 * Emit a single frame outside enc->lock while pinning active_emits so concurrent
 * invalidate() waits for in-flight VT callbacks to return before session teardown
 * (zero re-entrant mutex deadlock, zero session UAF).
 */
static OSStatus
iris_enc_emit_unlocked(struct iris_vt_encoder *enc, VTEncodeFrameRef ref,
    OSStatus emit_status, VTEncodeInfoFlags info_flags, CMSampleBufferRef sbuf)
{
	if (enc->invalidated || enc->session == NULL || ref == NULL) {
		return emit_status;
	}
	VTEncoderSessionRef sess = enc->session;
	enc->active_emits++;
	pthread_mutex_unlock(&enc->lock);
	OSStatus st = VTEncoderSessionEmitEncodedFrame(sess, ref, emit_status, info_flags, sbuf);
	pthread_mutex_lock(&enc->lock);
	if (enc->active_emits > 0u) {
		enc->active_emits--;
	}
	if (enc->active_emits == 0u && enc->cond_init) {
		pthread_cond_broadcast(&enc->emit_done_cond);
	}
	return st;
}

static void
iris_enc_pending_abort_all(struct iris_vt_encoder *enc, OSStatus status)
{
	VTEncodeFrameRef refs[IRIS_VT_ENC_PENDING_MAX];
	uint32_t count = iris_enc_pending_take_all_locked(enc, refs);
	if (count == 0u || enc->session == NULL) {
		return;
	}
	OSStatus err = status != noErr ? status : kVTVideoEncoderMalfunctionErr;
	VTEncoderSessionRef sess = enc->session;
	enc->active_emits++;
	pthread_mutex_unlock(&enc->lock);
	for (uint32_t i = 0; i < count; i++) {
		(void)VTEncoderSessionEmitEncodedFrame(sess, refs[i],
		    err, kVTEncodeInfo_FrameDropped, NULL);
	}
	pthread_mutex_lock(&enc->lock);
	if (enc->active_emits > 0u) {
		enc->active_emits--;
	}
	if (enc->active_emits == 0u && enc->cond_init) {
		pthread_cond_broadcast(&enc->emit_done_cond);
	}
}

static void
iris_enc_release_cf_props_locked(struct iris_vt_encoder *enc)
{
	if (enc->fmt_desc != NULL) {
		CFRelease(enc->fmt_desc);
		enc->fmt_desc = NULL;
	}
	if (enc->profile_level != NULL) {
		CFRelease(enc->profile_level);
		enc->profile_level = NULL;
	}
	if (enc->color_primaries != NULL) {
		CFRelease(enc->color_primaries);
		enc->color_primaries = NULL;
	}
	if (enc->transfer_function != NULL) {
		CFRelease(enc->transfer_function);
		enc->transfer_function = NULL;
	}
	if (enc->ycbcr_matrix != NULL) {
		CFRelease(enc->ycbcr_matrix);
		enc->ycbcr_matrix = NULL;
	}
	if (enc->mastering_display != NULL) {
		CFRelease(enc->mastering_display);
		enc->mastering_display = NULL;
	}
	if (enc->content_light_level != NULL) {
		CFRelease(enc->content_light_level);
		enc->content_light_level = NULL;
	}
	enc->last_ps_len = 0;
}

static void
iris_enc_close_hw_locked(struct iris_vt_encoder *enc)
{
	if (enc->fd >= 0 && enc->session_id != 0) {
		uint32_t sid = enc->session_id;
		(void)iris_enc_sys_ioctl(enc->fd, IRIS_IOC_CLOSE_SESSION, &sid);
		if (enc->frames_out > 0) {
			double avg_ms = (double)enc->total_hw_us / (double)enc->frames_out / 1000.0;
			double max_ms = (double)enc->max_hw_us / 1000.0;
			double wall_s = enc->last_frame_us > enc->first_frame_us ?
			    (double)(enc->last_frame_us - enc->first_frame_us) / 1e6 : 0.0;
			double eff_fps = wall_s > 0.05 ? (double)enc->frames_out / wall_s : 0.0;
			iris_enc_log("iris_vt_enc[%d]: closed sid=%u %s %ux%u in=%llu out=%llu "
			    "hw_avg=%.2fms hw_max=%.2fms wall_fps=%.1f\n",
			    getpid(), sid,
			    enc->iris_codec == IRIS_CODEC_HEVC ? "hevc" : "h264",
			    enc->width, enc->height,
			    (unsigned long long)enc->frames_in,
			    (unsigned long long)enc->frames_out,
			    avg_ms, max_ms, eff_fps);
		}
		enc->session_id = 0;
	}
	if (enc->fd >= 0) {
		(void)iris_enc_sys_close(enc->fd);
		enc->fd = -1;
	}
	enc->hw_opened = false;
}

static uint32_t
iris_enc_effective_bitrate_locked(const struct iris_vt_encoder *enc, uint32_t fps)
{
	uint32_t br = enc->bitrate_bps;
	if (br == 0u) {
		br = (enc->data_rate_limit_bps != 0u) ? enc->data_rate_limit_bps :
		    iris_enc_default_bitrate_ex(enc->width, enc->height, fps, enc->iris_codec, enc->is_10bit);
	} else if (enc->data_rate_limit_bps != 0u && enc->data_rate_limit_bps < br) {
		br = enc->data_rate_limit_bps;
	}
	if (br < 200000u) br = 200000u;
	if (br > 120000000u) br = 120000000u;
	return br;
}

static void iris_vt_refresh_color_space_locked(struct iris_vt_encoder *enc);

static OSStatus
iris_enc_ensure_hw_open_locked(struct iris_vt_encoder *enc)
{
	if (enc->hw_opened && enc->fd >= 0 && enc->session_id != 0) {
		return noErr;
	}
	if (enc->invalidated) {
		return kVTVideoEncoderMalfunctionErr;
	}
	if (enc->annexb_buf == NULL) {
		enc->annexb_buf = (uint8_t *)malloc(IRIS_VT_ENC_BITSTREAM_CAP);
		enc->avcc_buf = (uint8_t *)malloc(IRIS_VT_ENC_BITSTREAM_CAP);
		if (enc->annexb_buf == NULL || enc->avcc_buf == NULL) {
			free(enc->annexb_buf);
			free(enc->avcc_buf);
			enc->annexb_buf = NULL;
			enc->avcc_buf = NULL;
			return memFullErr;
		}
		enc->buf_cap = IRIS_VT_ENC_BITSTREAM_CAP;
	}
	if (enc->fd < 0) {
		enc->fd = iris_enc_sys_open("/dev/redwood-iris", O_RDWR | O_CLOEXEC);
		if (enc->fd < 0) {
			iris_enc_log("iris_vt_enc[%d]: open /dev/redwood-iris failed errno=%d\n",
			    getpid(), errno);
			return kVTVideoEncoderNotAvailableNowErr;
		}
	}

	uint32_t fps = enc->fps != 0 ? enc->fps : 30u;
	if (fps < 1u) fps = 1u;
	if (fps > 240u) fps = 240u;

	uint32_t bitrate = iris_enc_effective_bitrate_locked(enc, fps);
	uint32_t gop = iris_enc_compute_gop_frames(enc->gop_frames, enc->gop_duration_sec, fps);
	iris_vt_refresh_color_space_locked(enc);
	uint32_t eff_cs = enc->color_space;
	uint32_t packed_color = IRIS_COLOR_PACK_CICP(enc->color_full_range, eff_cs, enc->is_10bit,
	    enc->cicp_primaries, enc->cicp_transfer, enc->cicp_matrix);

	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = enc->iris_codec;
	sp.width = enc->width;
	sp.height = enc->height;
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.fps = fps;
	sp.bitrate_bps = bitrate;
	sp.gop_frames = gop;
	sp.rc_mode = enc->rc_mode;
	sp.color_full_range = packed_color;
	sp.profile = (enc->iris_codec == IRIS_CODEC_HEVC && enc->is_10bit) ?
	    IRIS_HEVC_PROFILE_MAIN10 : 0u;

	int rc = iris_enc_sys_ioctl(enc->fd, IRIS_IOC_OPEN_SESSION, &sp);
	if (rc != 0 || sp.session_id == 0) {
		int open_err = rc != 0 ? errno : 0;
		iris_enc_log("iris_vt_enc[%d]: OPEN_SESSION failed rc=%d errno=%d %s %ux%u@%u br=%u 10b=%u cs=%u\n",
		    getpid(), rc, open_err,
		    enc->iris_codec == IRIS_CODEC_HEVC ? "hevc" : "h264",
		    enc->width, enc->height, fps, bitrate, enc->is_10bit ? 1u : 0u, eff_cs);
		iris_enc_close_hw_locked(enc);
		if (open_err == EBUSY || open_err == EAGAIN) {
			return kVTVideoEncoderNotAvailableNowErr;
		}
		if (open_err == ENOMEM) {
			return memFullErr;
		}
		if (open_err == EOPNOTSUPP) {
			return kVTCouldNotFindVideoEncoderErr;
		}
		return kVTVideoEncoderMalfunctionErr;
	}

	enc->session_id = sp.session_id;
	enc->color_vui_packed = packed_color;
	enc->hw_opened = true;
	iris_enc_log("iris_vt_enc[%d]: opened sid=%u %s %ux%u@%ufps br=%u gop=%u rc=%u full=%u 10b=%u cs=%u cicp=%u/%u/%u\n",
	    getpid(), enc->session_id,
	    enc->iris_codec == IRIS_CODEC_HEVC ? "hevc" : "h264",
	    enc->width, enc->height, fps, bitrate, gop, enc->rc_mode, enc->color_full_range,
	    enc->is_10bit ? 1u : 0u, eff_cs,
	    (unsigned)enc->cicp_primaries, (unsigned)enc->cicp_transfer, (unsigned)enc->cicp_matrix);
	return noErr;
}

static bool
iris_enc_cfdata_exact_len(CFDataRef d, size_t expected)
{
	if (d == NULL) {
		return false;
	}
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_ENC_W17_HOST_TEST)
	return (size_t)CFDataGetLength(d) == expected;
#else
	(void)expected;
	return true;
#endif
}

static CFStringRef
iris_enc_cfstr_for_primaries(uint8_t p)
{
	switch (p) {
	case 9u:  return kCMFormatDescriptionColorPrimaries_ITU_R_2020;
	case 12u: return CFSTR("P3_D65");
	case 11u: return CFSTR("DCI_P3");
	case 6u:  return CFSTR("SMPTE_C");
	case 5u:  return CFSTR("EBU_3213");
	default:  return CFSTR("ITU_R_709_2");
	}
}

static CFStringRef
iris_enc_cfstr_for_transfer(uint8_t t)
{
	switch (t) {
	case 16u: return kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ;
	case 18u: return kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG;
	case 13u: return CFSTR("IEC_sRGB");
	case 8u:  return CFSTR("Linear");
	case 7u:  return CFSTR("SMPTE_240M_1995");
	case 14u:
	case 15u: return CFSTR("ITU_R_2020");
	default:  return CFSTR("ITU_R_709_2");
	}
}

static CFStringRef
iris_enc_cfstr_for_matrix(uint8_t m)
{
	switch (m) {
	case 9u: return kCMFormatDescriptionYCbCrMatrix_ITU_R_2020;
	case 5u:
	case 6u: return CFSTR("ITU_R_601_4");
	case 7u: return CFSTR("SMPTE_240M_1995");
	default: return CFSTR("ITU_R_709_2");
	}
}

static OSStatus
iris_enc_update_format_desc_locked(struct iris_vt_encoder *enc,
    const struct iris_nal_parse_result *res)
{
	bool complete_ps = (enc->iris_codec == IRIS_CODEC_HEVC) ?
	    (res->has_vps && res->has_sps && res->has_pps && res->ps_count >= 3u) :
	    (res->has_sps && res->has_pps && res->ps_count >= 2u);
	if (!complete_ps) {
		return enc->fmt_desc != NULL ? noErr : kVTVideoEncoderMalfunctionErr;
	}
	if (enc->fmt_desc != NULL &&
	    res->ps_used == enc->last_ps_len &&
	    memcmp(res->ps_buf, enc->last_ps_blob, res->ps_used) == 0) {
		return noErr;
	}

	CMFormatDescriptionRef base_desc = NULL;
	OSStatus st;
	if (enc->iris_codec == IRIS_CODEC_HEVC) {
		st = CMVideoFormatDescriptionCreateFromHEVCParameterSets(kCFAllocatorDefault,
		    res->ps_count, res->ps_ptrs, res->ps_lens, 4, NULL, &base_desc);
	} else {
		st = CMVideoFormatDescriptionCreateFromH264ParameterSets(kCFAllocatorDefault,
		    res->ps_count, res->ps_ptrs, res->ps_lens, 4, &base_desc);
	}
	if (st != noErr || base_desc == NULL) {
		iris_enc_log("iris_vt_enc[%d]: CMVideoFormatDescriptionCreateFrom* failed (%d) ps_cnt=%zu\n",
		    getpid(), (int)st, res->ps_count);
		return st != noErr ? st : kVTVideoEncoderMalfunctionErr;
	}

	/* Merge hvcC/avcC atom + exact Display P3 / BT.709 / BT.601 / HDR10 / HLG extensions */
	CMFormatDescriptionRef vt_desc = NULL;
	CFDictionaryRef base_ext = CMFormatDescriptionGetExtensions(base_desc);
	CFMutableDictionaryRef ext = base_ext != NULL ?
	    CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, base_ext) :
	    CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
	        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (ext != NULL) {
		if (enc->cicp_primaries == 0u || enc->cicp_transfer == 0u || enc->cicp_matrix == 0u) {
			iris_vt_refresh_color_space_locked(enc);
		}
		CFStringRef cp = enc->color_primaries != NULL ? enc->color_primaries :
		    iris_enc_cfstr_for_primaries(enc->cicp_primaries);
		CFStringRef tf = enc->transfer_function != NULL ? enc->transfer_function :
		    iris_enc_cfstr_for_transfer(enc->cicp_transfer);
		CFStringRef ym = enc->ycbcr_matrix != NULL ? enc->ycbcr_matrix :
		    iris_enc_cfstr_for_matrix(enc->cicp_matrix);
		CFDictionarySetValue(ext, kCMFormatDescriptionExtension_ColorPrimaries, cp);
		CFDictionarySetValue(ext, kCMFormatDescriptionExtension_TransferFunction, tf);
		CFDictionarySetValue(ext, kCMFormatDescriptionExtension_YCbCrMatrix, ym);
		CFDictionarySetValue(ext, CFSTR("CVImageBufferChromaLocationTopField"), CFSTR("Left"));
		CFDictionarySetValue(ext, CFSTR("CVImageBufferChromaLocationBottomField"), CFSTR("Left"));
		if (enc->mastering_display != NULL &&
		    iris_enc_cfdata_exact_len(enc->mastering_display, IRIS_W17_HDR_MDCV_BYTES)) {
			CFDictionarySetValue(ext, CFSTR("MasteringDisplayColorVolume"), enc->mastering_display);
		}
		if (enc->content_light_level != NULL &&
		    iris_enc_cfdata_exact_len(enc->content_light_level, IRIS_W17_HDR_CLLI_BYTES)) {
			CFDictionarySetValue(ext, CFSTR("ContentLightLevelInfo"), enc->content_light_level);
		}
		CFDictionarySetValue(ext, kCMFormatDescriptionExtension_FullRangeVideo,
		    enc->color_full_range != 0 ? kCFBooleanTrue : kCFBooleanFalse);
		if (enc->session != NULL) {
			OSStatus vst = VTEncoderSessionCreateVideoFormatDescription(enc->session,
			    enc->codec, (int32_t)enc->width, (int32_t)enc->height, ext, &vt_desc);
			if (vst != noErr) {
				vt_desc = NULL;
			}
		}
		/* Fallback: if VTEncoderSessionCreateVideoFormatDescription failed, rebuild desc WITH ext
		 * so P3_D65/BT.709/BT.2020/HLG/PQ/mdcv/clli extensions are never silently lost. */
		if (vt_desc == NULL && enc->iris_codec == IRIS_CODEC_HEVC) {
			CMFormatDescriptionRef fb_desc = NULL;
			if (CMVideoFormatDescriptionCreateFromHEVCParameterSets(kCFAllocatorDefault,
			    res->ps_count, res->ps_ptrs, res->ps_lens, 4, ext, &fb_desc) == noErr &&
			    fb_desc != NULL) {
				vt_desc = fb_desc;
			}
		}
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_ENC_W17_VUI_HOST_TEST)
		if (vt_desc == NULL && enc->iris_codec == IRIS_CODEC_H264) {
			CMFormatDescriptionRef fb_desc = NULL;
			if (CMVideoFormatDescriptionCreate(kCFAllocatorDefault, enc->codec,
			    (int32_t)enc->width, (int32_t)enc->height, ext, &fb_desc) == noErr &&
			    fb_desc != NULL) {
				vt_desc = fb_desc;
			}
		}
#endif
		CFRelease(ext);
	}

	if (enc->fmt_desc != NULL) {
		CFRelease(enc->fmt_desc);
	}
	if (vt_desc != NULL) {
		enc->fmt_desc = vt_desc;
		CFRelease(base_desc);
	} else {
		enc->fmt_desc = base_desc;
	}
	memcpy(enc->last_ps_blob, res->ps_buf, res->ps_used);
	enc->last_ps_len = res->ps_used;
	return noErr;
}

static OSStatus
iris_enc_emit_output_locked(struct iris_vt_encoder *enc, const struct iris_encode_frame *ef)
{
	struct iris_enc_pending_frame pf;
	if (!iris_enc_pending_pop(enc, ef->out_tag, &pf)) {
		return noErr;
	}

	struct iris_nal_parse_result parsed;
	if (!iris_annexb_to_avcc_hvcc(enc->annexb_buf, ef->out_len, enc->iris_codec,
	    enc->avcc_buf, enc->buf_cap, &parsed)) {
		iris_enc_log("iris_vt_enc[%d]: annexb parse failed len=%u tag=%llu\n",
		    getpid(), ef->out_len, (unsigned long long)ef->out_tag);
		(void)iris_enc_emit_unlocked(enc, pf.frame_ref,
		    kVTVideoEncoderMalfunctionErr, kVTEncodeInfo_FrameDropped, NULL);
		return kVTVideoEncoderMalfunctionErr;
	}

	OSStatus st = iris_enc_update_format_desc_locked(enc, &parsed);
	if (st != noErr || enc->fmt_desc == NULL) {
		OSStatus fail_st = st != noErr ? st : kVTVideoEncoderMalfunctionErr;
		(void)iris_enc_emit_unlocked(enc, pf.frame_ref,
		    fail_st, kVTEncodeInfo_FrameDropped, NULL);
		return fail_st;
	}

	CMBlockBufferRef block = NULL;
	st = CMBlockBufferCreateWithMemoryBlock(kCFAllocatorDefault, NULL, parsed.payload_len,
	    kCFAllocatorDefault, NULL, 0, parsed.payload_len, 0, &block);
	if (st != kCMBlockBufferNoErr || block == NULL) {
		(void)iris_enc_emit_unlocked(enc, pf.frame_ref,
		    memFullErr, kVTEncodeInfo_FrameDropped, NULL);
		return memFullErr;
	}
	st = CMBlockBufferReplaceDataBytes(enc->avcc_buf, block, 0, parsed.payload_len);
	if (st != kCMBlockBufferNoErr) {
		CFRelease(block);
		(void)iris_enc_emit_unlocked(enc, pf.frame_ref,
		    st, kVTEncodeInfo_FrameDropped, NULL);
		return st;
	}

	CMSampleTimingInfo timing;
	timing.duration = pf.duration;
	timing.presentationTimeStamp = pf.pts;
	timing.decodeTimeStamp = kCMTimeInvalid; /* No B-frame reordering: DTS == PTS */
	if ((timing.presentationTimeStamp.flags & 1u) != 0u &&
	    timing.presentationTimeStamp.timescale > 0) {
		bool pts_clamped = false;
		(void)iris_enc_pts_guard_step(&enc->pts_guard, false, true,
		    &timing.presentationTimeStamp.value, &timing.presentationTimeStamp.timescale,
		    false, 0, 0, &pts_clamped, NULL);
		if (pts_clamped && (enc->pts_guard.pts_clamps == 1ULL || (enc->pts_guard.pts_clamps % 100ULL) == 0ULL)) {
			iris_enc_log("iris_vt_enc[%d]: clamped non-monotonic PTS sid=%u clamps=%llu val=%lld/%d\n",
			    getpid(), enc->session_id, (unsigned long long)enc->pts_guard.pts_clamps,
			    (long long)timing.presentationTimeStamp.value,
			    (int)timing.presentationTimeStamp.timescale);
		}
	}

	size_t sample_size = parsed.payload_len;
	CMSampleBufferRef sbuf = NULL;
	st = CMSampleBufferCreateReady(kCFAllocatorDefault, block, enc->fmt_desc,
	    1, 1, &timing, 1, &sample_size, &sbuf);
	CFRelease(block);
	if (st != noErr || sbuf == NULL) {
		OSStatus fail_st = st != noErr ? st : memFullErr;
		(void)iris_enc_emit_unlocked(enc, pf.frame_ref,
		    fail_st, kVTEncodeInfo_FrameDropped, NULL);
		return fail_st;
	}

	bool is_sync = parsed.is_keyframe || ((ef->flags & IRIS_ENC_OUT_KEYFRAME) != 0);
	CFArrayRef atts = CMSampleBufferGetSampleAttachmentsArray(sbuf, true);
	if (atts != NULL && CFArrayGetCount(atts) > 0) {
		CFMutableDictionaryRef dict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(atts, 0);
		if (dict != NULL) {
			CFDictionarySetValue(dict, kCMSampleAttachmentKey_NotSync,
			    is_sync ? kCFBooleanFalse : kCFBooleanTrue);
			CFDictionarySetValue(dict, kCMSampleAttachmentKey_DependsOnOthers,
			    is_sync ? kCFBooleanFalse : kCFBooleanTrue);
		}
	}

	enc->frames_out++;
	enc->total_hw_us += ef->encode_us;
	if (ef->encode_us > enc->max_hw_us) {
		enc->max_hw_us = ef->encode_us;
	}
	enc->last_frame_us = iris_enc_now_us();

	st = iris_enc_emit_unlocked(enc, pf.frame_ref, noErr, 0, sbuf);
	CFRelease(sbuf);
	return st;
}

/* ---- CMBaseClass callbacks ------------------------------------------------------------------ */

static OSStatus
iris_vt_enc_invalidate(CFTypeRef obj)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	if (enc == NULL || !enc->lock_init) {
		return noErr;
	}
	pthread_mutex_lock(&enc->lock);
	enc->invalidated = true;
	VTEncodeFrameRef refs[IRIS_VT_ENC_PENDING_MAX];
	uint32_t count = iris_enc_pending_take_all_locked(enc, refs);
	while (enc->active_emits > 0u && enc->cond_init) {
		pthread_cond_wait(&enc->emit_done_cond, &enc->lock);
	}
	VTEncoderSessionRef sess = enc->session;
	enc->session = NULL;
	iris_enc_close_hw_locked(enc);
	pthread_mutex_unlock(&enc->lock);

	/* Emit dropped notifications outside enc->lock before returning to VideoToolbox. */
	if (sess != NULL) {
		for (uint32_t i = 0; i < count; i++) {
			(void)VTEncoderSessionEmitEncodedFrame(sess, refs[i],
			    kVTVideoEncoderMalfunctionErr, kVTEncodeInfo_FrameDropped, NULL);
		}
	}
	return noErr;
}

static void
iris_vt_enc_finalize(CFTypeRef obj)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	if (enc == NULL) {
		return;
	}
	if (enc->lock_init) {
		pthread_mutex_lock(&enc->lock);
		enc->invalidated = true;
		while (enc->active_emits > 0u && enc->cond_init) {
			pthread_cond_wait(&enc->emit_done_cond, &enc->lock);
		}
		enc->session = NULL;
		iris_enc_close_hw_locked(enc);
		iris_enc_release_cf_props_locked(enc);
		free(enc->annexb_buf);
		free(enc->avcc_buf);
		enc->annexb_buf = NULL;
		enc->avcc_buf = NULL;
		enc->buf_cap = 0;
		pthread_mutex_unlock(&enc->lock);
		if (enc->cond_init) {
			pthread_cond_destroy(&enc->emit_done_cond);
			enc->cond_init = false;
		}
		pthread_mutex_destroy(&enc->lock);
		enc->lock_init = false;
	}
}

static CFStringRef
iris_vt_enc_copy_debug_desc(CFTypeRef obj)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	if (enc == NULL) {
		return CFSTR("IrisVTEncoder");
	}
	return CFStringCreateWithFormat(kCFAllocatorDefault, NULL,
	    CFSTR("IrisVTEncoder(%s %ux%u sid=%u)"),
	    enc->iris_codec == IRIS_CODEC_HEVC ? "hevc" : "h264",
	    enc->width, enc->height, enc->session_id);
}

static bool
iris_cf_number_to_double(CFTypeRef val, double *out)
{
	if (val == NULL || CFGetTypeID(val) != CFNumberGetTypeID()) {
		return false;
	}
	return CFNumberGetValue((CFNumberRef)val, kCFNumberDoubleType, out);
}

static void
iris_vt_refresh_color_space_locked(struct iris_vt_encoder *enc)
{
	char cp[64] = { 0 }, tf[64] = { 0 }, ym[64] = { 0 };
	if (enc->color_primaries != NULL) {
		(void)CFStringGetCString(enc->color_primaries, cp, sizeof(cp), kCFStringEncodingUTF8);
	}
	if (enc->transfer_function != NULL) {
		(void)CFStringGetCString(enc->transfer_function, tf, sizeof(tf), kCFStringEncodingUTF8);
	}
	if (enc->ycbcr_matrix != NULL) {
		(void)CFStringGetCString(enc->ycbcr_matrix, ym, sizeof(ym), kCFStringEncodingUTF8);
	}
	uint32_t next_cs = IRIS_COLOR_SPACE_BT709;
	uint8_t next_p = 1u, next_t = 1u, next_m = 1u;
	iris_enc_resolve_cicp_from_names(
	    cp[0] ? cp : NULL, tf[0] ? tf : NULL, ym[0] ? ym : NULL,
	    enc->is_10bit, &next_cs, &next_p, &next_t, &next_m);
	uint32_t next_packed = IRIS_COLOR_PACK_CICP(enc->color_full_range, next_cs, enc->is_10bit,
	    next_p, next_t, next_m);
	if (enc->hw_opened && enc->frames_in == 0 &&
	    (next_cs != enc->color_space || next_packed != enc->color_vui_packed)) {
		iris_enc_close_hw_locked(enc);
	}
	enc->color_space = next_cs;
	enc->cicp_primaries = next_p;
	enc->cicp_transfer = next_t;
	enc->cicp_matrix = next_m;
}

static void
iris_vt_enc_push_runtime_params_locked(struct iris_vt_encoder *enc,
    uint32_t bitrate_bps, uint32_t gop_frames, uint32_t rt_flags)
{
	if (!enc->hw_opened || enc->frames_in == 0 || enc->fd < 0 || enc->session_id == 0) {
		return;
	}
	if (bitrate_bps == 0u && gop_frames == 0u && rt_flags == 0u) {
		return;
	}
	struct iris_enc_runtime_params rp;
	memset(&rp, 0, sizeof(rp));
	rp.session_id = enc->session_id;
	rp.bitrate_bps = bitrate_bps;
	rp.gop_frames = gop_frames;
	rp.flags = rt_flags;
	/* Best-effort dynamic update (silently tolerated if running on older kernel returning ENOTTY). */
	(void)iris_enc_sys_ioctl(enc->fd, IRIS_IOC_SET_ENC_PARAM, &rp);
}

static OSStatus
iris_vt_enc_apply_property_locked(struct iris_vt_encoder *enc, CFStringRef key, CFTypeRef val)
{
	if (key == NULL) {
		return paramErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_AverageBitRate)) {
		double br = 0;
		if (iris_cf_number_to_double(val, &br) && br > 0) {
			if (br < 200000.0) br = 200000.0;
			if (br > 120000000.0) br = 120000000.0;
			uint32_t fps = enc->fps ? enc->fps : 30u;
			uint32_t old_eff = iris_enc_effective_bitrate_locked(enc, fps);
			enc->bitrate_bps = (uint32_t)br;
			uint32_t new_eff = iris_enc_effective_bitrate_locked(enc, fps);
			if (enc->hw_opened && enc->frames_in == 0 && new_eff != old_eff) {
				iris_enc_close_hw_locked(enc);
			} else if (enc->hw_opened && enc->frames_in > 0 && new_eff != old_eff) {
				iris_vt_enc_push_runtime_params_locked(enc, new_eff, 0u, 0u);
			}
		}
		return noErr;
	}
	if (CFEqual(key, CFSTR("ConstantBitRate"))) {
		double br = 0;
		if (iris_cf_number_to_double(val, &br) && br > 0) {
			if (br < 200000.0) br = 200000.0;
			if (br > 120000000.0) br = 120000000.0;
			uint32_t fps = enc->fps ? enc->fps : 30u;
			uint32_t old_eff = iris_enc_effective_bitrate_locked(enc, fps);
			uint32_t prev_rc = enc->rc_mode;
			enc->rc_mode = IRIS_RC_MODE_CBR;
			enc->bitrate_bps = (uint32_t)br;
			uint32_t new_eff = iris_enc_effective_bitrate_locked(enc, fps);
			if (enc->hw_opened && enc->frames_in == 0 &&
			    (new_eff != old_eff || prev_rc != IRIS_RC_MODE_CBR)) {
				iris_enc_close_hw_locked(enc);
			} else if (enc->hw_opened && enc->frames_in > 0 && new_eff != old_eff) {
				iris_vt_enc_push_runtime_params_locked(enc, new_eff, 0u, 0u);
			}
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_ExpectedFrameRate)) {
		double fps = 0;
		if (iris_cf_number_to_double(val, &fps) && fps > 0) {
			if (fps < 1.0) fps = 1.0;
			if (fps > 240.0) fps = 240.0;
			uint32_t next_fps = (uint32_t)(fps + 0.5);
			if (enc->hw_opened && enc->frames_in == 0 && next_fps != enc->fps) {
				iris_enc_close_hw_locked(enc);
			} else if (enc->hw_opened && enc->frames_in > 0 && next_fps != enc->fps) {
				uint32_t dyn_gop = (enc->gop_frames == 0u && enc->gop_duration_sec > 0.0) ?
				    iris_enc_compute_gop_frames(0u, enc->gop_duration_sec, next_fps) : 0u;
				iris_vt_enc_push_runtime_params_locked(enc, 0u, dyn_gop,
				    IRIS_ENC_RT_FLAG_SET_FPS | (next_fps & IRIS_ENC_RT_FPS_MASK));
			}
			enc->fps = next_fps;
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_MaxKeyFrameInterval)) {
		double gop = 0;
		if (iris_cf_number_to_double(val, &gop) && gop >= 0) {
			uint32_t next_gop = gop > 600.0 ? 600u : (uint32_t)(gop + 0.5);
			if (enc->hw_opened && enc->frames_in == 0 && next_gop != enc->gop_frames) {
				iris_enc_close_hw_locked(enc);
			} else if (enc->hw_opened && enc->frames_in > 0 &&
			    next_gop > 0u && next_gop != enc->gop_frames) {
				iris_vt_enc_push_runtime_params_locked(enc, 0u, next_gop, 0u);
			}
			enc->gop_frames = next_gop;
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration)) {
		double sec = 0;
		if (iris_cf_number_to_double(val, &sec) && sec >= 0) {
			if (enc->hw_opened && enc->frames_in == 0 && sec != enc->gop_duration_sec) {
				iris_enc_close_hw_locked(enc);
			} else if (enc->hw_opened && enc->frames_in > 0 &&
			    sec != enc->gop_duration_sec && enc->gop_frames == 0u && sec > 0.0) {
				uint32_t fps = enc->fps ? enc->fps : 30u;
				uint32_t dyn_gop = iris_enc_compute_gop_frames(0u, sec, fps);
				if (dyn_gop > 0u) {
					iris_vt_enc_push_runtime_params_locked(enc, 0u, dyn_gop, 0u);
				}
			}
			enc->gop_duration_sec = sec;
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_ProfileLevel)) {
		if (val == NULL) {
			if (enc->profile_level != NULL) {
				CFRelease(enc->profile_level);
				enc->profile_level = NULL;
			}
			return noErr;
		}
		if (CFGetTypeID(val) == CFStringGetTypeID()) {
			CFStringRef ps = (CFStringRef)val;
			/* Always reject 4:2:2 10-bit profiles so callers needing 4:2:2 fall back cleanly */
			if (CFStringFind(ps, CFSTR("Main42210"), 0).location != kCFNotFound) {
				return kVTPropertyNotSupportedErr;
			}
			bool want_10 = (CFStringFind(ps, CFSTR("Main10"), 0).location != kCFNotFound);
			if (want_10) {
				if (enc->iris_codec != IRIS_CODEC_HEVC) {
					return kVTPropertyNotSupportedErr;
				}
				if (enc->hw_opened && enc->frames_in == 0 && !enc->is_10bit) {
					iris_enc_close_hw_locked(enc);
				}
				enc->is_10bit = true;
			} else if (enc->iris_codec == IRIS_CODEC_HEVC &&
			    CFStringFind(ps, CFSTR("HEVC_Main"), 0).location != kCFNotFound) {
				if (enc->hw_opened && enc->frames_in == 0 && enc->is_10bit) {
					iris_enc_close_hw_locked(enc);
				}
				enc->is_10bit = false;
			}
			if (enc->profile_level != NULL) {
				CFRelease(enc->profile_level);
			}
			enc->profile_level = (CFStringRef)CFRetain(ps);
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_RealTime)) {
		if (val != NULL && CFGetTypeID(val) == CFBooleanGetTypeID()) {
			enc->real_time = CFBooleanGetValue((CFBooleanRef)val);
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_AllowFrameReordering)) {
		if (val != NULL && CFGetTypeID(val) == CFBooleanGetTypeID()) {
			enc->allow_reordering = CFBooleanGetValue((CFBooleanRef)val);
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_ColorPrimaries)) {
		if (enc->color_primaries != NULL) {
			CFRelease(enc->color_primaries);
			enc->color_primaries = NULL;
		}
		if (val != NULL && CFGetTypeID(val) == CFStringGetTypeID()) {
			enc->color_primaries = (CFStringRef)CFRetain(val);
		}
		iris_vt_refresh_color_space_locked(enc);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_TransferFunction)) {
		if (enc->transfer_function != NULL) {
			CFRelease(enc->transfer_function);
			enc->transfer_function = NULL;
		}
		if (val != NULL && CFGetTypeID(val) == CFStringGetTypeID()) {
			enc->transfer_function = (CFStringRef)CFRetain(val);
		}
		iris_vt_refresh_color_space_locked(enc);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_YCbCrMatrix)) {
		if (enc->ycbcr_matrix != NULL) {
			CFRelease(enc->ycbcr_matrix);
			enc->ycbcr_matrix = NULL;
		}
		if (val != NULL && CFGetTypeID(val) == CFStringGetTypeID()) {
			enc->ycbcr_matrix = (CFStringRef)CFRetain(val);
		}
		iris_vt_refresh_color_space_locked(enc);
		return noErr;
	}
	if (CFEqual(key, CFSTR("MasteringDisplayColorVolume"))) {
		if (val != NULL &&
		    (CFGetTypeID(val) != CFDataGetTypeID() ||
		     !iris_enc_cfdata_exact_len((CFDataRef)val, IRIS_W17_HDR_MDCV_BYTES))) {
			return paramErr;
		}
		if (enc->mastering_display != NULL) {
			CFRelease(enc->mastering_display);
			enc->mastering_display = NULL;
		}
		if (val != NULL) {
			enc->mastering_display = (CFDataRef)CFRetain(val);
		}
		return noErr;
	}
	if (CFEqual(key, CFSTR("ContentLightLevelInfo"))) {
		if (val != NULL &&
		    (CFGetTypeID(val) != CFDataGetTypeID() ||
		     !iris_enc_cfdata_exact_len((CFDataRef)val, IRIS_W17_HDR_CLLI_BYTES))) {
			return paramErr;
		}
		if (enc->content_light_level != NULL) {
			CFRelease(enc->content_light_level);
			enc->content_light_level = NULL;
		}
		if (val != NULL) {
			enc->content_light_level = (CFDataRef)CFRetain(val);
		}
		return noErr;
	}
	if (CFEqual(key, CFSTR("HDRMetadataInsertionMode")) ||
	    CFEqual(key, CFSTR("PreserveDynamicHDRMetadata"))) {
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_DataRateLimits)) {
		/* CFArray of pairs [bytes, duration_sec]: cap effective bitrate pre-open and mid-session */
		uint32_t fps = enc->fps ? enc->fps : 30u;
		uint32_t old_eff = iris_enc_effective_bitrate_locked(enc, fps);
		if (val == NULL) {
			enc->data_rate_limit_bps = 0u;
		} else if (CFGetTypeID(val) == CFArrayGetTypeID()) {
			CFArrayRef arr = (CFArrayRef)val;
			if (CFArrayGetCount(arr) >= 2) {
				double lim_bytes = 0.0, lim_sec = 0.0;
				if (iris_cf_number_to_double(CFArrayGetValueAtIndex(arr, 0), &lim_bytes) &&
				    iris_cf_number_to_double(CFArrayGetValueAtIndex(arr, 1), &lim_sec)) {
					uint32_t lim_bps = iris_enc_compute_data_rate_bps(lim_bytes, lim_sec);
					if (lim_bps > 0u) {
						enc->data_rate_limit_bps = lim_bps;
					}
				}
			}
		}
		uint32_t new_eff = iris_enc_effective_bitrate_locked(enc, fps);
		if (enc->hw_opened && enc->frames_in == 0 && new_eff != old_eff) {
			iris_enc_close_hw_locked(enc);
		} else if (enc->hw_opened && enc->frames_in > 0 && new_eff != old_eff) {
			iris_vt_enc_push_runtime_params_locked(enc, new_eff, 0u, 0u);
		}
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_AllowTemporalCompression) ||
	    CFEqual(key, kVTCompressionPropertyKey_Quality) ||
	    CFEqual(key, kVTCompressionPropertyKey_CleanAperture) ||
	    CFEqual(key, kVTCompressionPropertyKey_PixelAspectRatio) ||
	    CFEqual(key, kVTCompressionPropertyKey_H264EntropyMode) ||
	    CFEqual(key, kVTCompressionPropertyKey_BaseLayerFrameRate) ||
	    CFEqual(key, kVTCompressionPropertyKey_MaxFrameDelayCount) ||
	    CFEqual(key, kVTCompressionPropertyKey_MoreFramesBeforeStart) ||
	    CFEqual(key, kVTCompressionPropertyKey_MoreFramesAfterEnd) ||
	    CFEqual(key, kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality) ||
	    CFEqual(key, kVTCompressionPropertyKey_MaximizePowerEfficiency)) {
		return noErr;
	}
	return kVTPropertyNotSupportedErr;
}

static OSStatus
iris_vt_enc_set_property(CFTypeRef obj, CFStringRef key, CFTypeRef val)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	if (enc == NULL || !enc->lock_init || key == NULL) {
		return paramErr;
	}
	pthread_mutex_lock(&enc->lock);
	OSStatus st = enc->invalidated ? kVTVideoEncoderMalfunctionErr :
	    iris_vt_enc_apply_property_locked(enc, key, val);
	pthread_mutex_unlock(&enc->lock);
	return st;
}

static OSStatus
iris_vt_enc_copy_property(CFTypeRef obj, CFStringRef key, CFAllocatorRef allocator, void *out_val)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	if (enc == NULL || key == NULL || out_val == NULL) {
		return paramErr;
	}
	*(CFTypeRef *)out_val = NULL;

	if (CFEqual(key, CFSTR("UsingHardwareAcceleratedVideoEncoder"))) {
		*(CFTypeRef *)out_val = CFRetain(kCFBooleanTrue);
		return noErr;
	}
	if (CFEqual(key, CFSTR("EncoderID"))) {
		*(CFTypeRef *)out_val = CFRetain(enc->iris_codec == IRIS_CODEC_HEVC ?
		    IRIS_VT_ENC_ID_HEVC_CANONICAL : IRIS_VT_ENC_ID_H264_CANONICAL);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_AllowFrameReordering)) {
		*(CFTypeRef *)out_val = CFRetain(kCFBooleanFalse);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_RealTime)) {
		pthread_mutex_lock(&enc->lock);
		bool rt = enc->real_time;
		pthread_mutex_unlock(&enc->lock);
		*(CFTypeRef *)out_val = CFRetain(rt ? kCFBooleanTrue : kCFBooleanFalse);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_ProfileLevel)) {
		pthread_mutex_lock(&enc->lock);
		CFStringRef out_pl = enc->profile_level;
		if (out_pl == NULL) {
			if (enc->iris_codec == IRIS_CODEC_HEVC) {
				out_pl = enc->is_10bit ?
				    CFSTR("HEVC_Main10_AutoLevel") : CFSTR("HEVC_Main_AutoLevel");
			} else {
				out_pl = CFSTR("H264_High_AutoLevel");
			}
		}
		*(CFTypeRef *)out_val = CFRetain(out_pl);
		pthread_mutex_unlock(&enc->lock);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_AverageBitRate)) {
		pthread_mutex_lock(&enc->lock);
		int32_t br = (int32_t)iris_enc_effective_bitrate_locked(enc, enc->fps ? enc->fps : 30u);
		pthread_mutex_unlock(&enc->lock);
		*(CFTypeRef *)out_val = CFNumberCreate(allocator, kCFNumberSInt32Type, &br);
		return noErr;
	}
	if (CFEqual(key, CFSTR("ConstantBitRate"))) {
		pthread_mutex_lock(&enc->lock);
		int32_t cbr = (enc->rc_mode == IRIS_RC_MODE_CBR) ? (int32_t)enc->bitrate_bps : 0;
		pthread_mutex_unlock(&enc->lock);
		*(CFTypeRef *)out_val = CFNumberCreate(allocator, kCFNumberSInt32Type, &cbr);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_ExpectedFrameRate)) {
		pthread_mutex_lock(&enc->lock);
		int32_t fps = (int32_t)(enc->fps != 0 ? enc->fps : 30u);
		pthread_mutex_unlock(&enc->lock);
		*(CFTypeRef *)out_val = CFNumberCreate(allocator, kCFNumberSInt32Type, &fps);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_NumberOfPendingFrames)) {
		pthread_mutex_lock(&enc->lock);
		int32_t n = 0;
		for (uint32_t i = 0; i < IRIS_VT_ENC_PENDING_MAX; i++) {
			if (enc->pending[i].in_use) n++;
		}
		pthread_mutex_unlock(&enc->lock);
		*(CFTypeRef *)out_val = CFNumberCreate(allocator, kCFNumberSInt32Type, &n);
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_ColorPrimaries)) {
		pthread_mutex_lock(&enc->lock);
		CFTypeRef v = enc->color_primaries != NULL ? CFRetain(enc->color_primaries) : NULL;
		pthread_mutex_unlock(&enc->lock);
		if (v == NULL) return IRIS_CM_PROP_NOT_FOUND;
		*(CFTypeRef *)out_val = v;
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_TransferFunction)) {
		pthread_mutex_lock(&enc->lock);
		CFTypeRef v = enc->transfer_function != NULL ? CFRetain(enc->transfer_function) : NULL;
		pthread_mutex_unlock(&enc->lock);
		if (v == NULL) return IRIS_CM_PROP_NOT_FOUND;
		*(CFTypeRef *)out_val = v;
		return noErr;
	}
	if (CFEqual(key, kVTCompressionPropertyKey_YCbCrMatrix)) {
		pthread_mutex_lock(&enc->lock);
		CFTypeRef v = enc->ycbcr_matrix != NULL ? CFRetain(enc->ycbcr_matrix) : NULL;
		pthread_mutex_unlock(&enc->lock);
		if (v == NULL) return IRIS_CM_PROP_NOT_FOUND;
		*(CFTypeRef *)out_val = v;
		return noErr;
	}
	if (CFEqual(key, CFSTR("MasteringDisplayColorVolume"))) {
		pthread_mutex_lock(&enc->lock);
		CFTypeRef v = enc->mastering_display != NULL ? CFRetain(enc->mastering_display) : NULL;
		pthread_mutex_unlock(&enc->lock);
		if (v == NULL) return IRIS_CM_PROP_NOT_FOUND;
		*(CFTypeRef *)out_val = v;
		return noErr;
	}
	if (CFEqual(key, CFSTR("ContentLightLevelInfo"))) {
		pthread_mutex_lock(&enc->lock);
		CFTypeRef v = enc->content_light_level != NULL ? CFRetain(enc->content_light_level) : NULL;
		pthread_mutex_unlock(&enc->lock);
		if (v == NULL) return IRIS_CM_PROP_NOT_FOUND;
		*(CFTypeRef *)out_val = v;
		return noErr;
	}
	return IRIS_CM_PROP_NOT_FOUND;
}

/* ---- VTVideoEncoderClass callbacks ---------------------------------------------------------- */

#ifndef IRIS_VT_HOST_TEST
static CFStringRef g_iris_enc_spec_enable_hw_key = NULL;
static CFStringRef g_iris_enc_spec_encoder_id_key = NULL;
static CFStringRef g_iris_enc_spec_tiled_key = NULL;
static pthread_once_t g_iris_enc_spec_keys_once = PTHREAD_ONCE_INIT;

static void
iris_enc_init_spec_keys(void)
{
	void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
	    RTLD_LAZY | RTLD_NOLOAD);
	if (vt != NULL) {
		CFStringRef *k_en = (CFStringRef *)dlsym(vt,
		    "kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder");
		if (k_en != NULL && *k_en != NULL) {
			g_iris_enc_spec_enable_hw_key = *k_en;
		}
		CFStringRef *k_id = (CFStringRef *)dlsym(vt,
		    "kVTVideoEncoderSpecification_EncoderID");
		if (k_id != NULL && *k_id != NULL) {
			g_iris_enc_spec_encoder_id_key = *k_id;
		}
		CFStringRef *k_tiled = (CFStringRef *)dlsym(vt,
		    "kVTVideoEncoderSpecification_TiledCompression");
		if (k_tiled != NULL && *k_tiled != NULL) {
			g_iris_enc_spec_tiled_key = *k_tiled;
		}
	}
}
#endif

static bool
iris_enc_spec_allows_hw(CFDictionaryRef spec, uint32_t iris_codec)
{
	if (spec == NULL) {
		return true;
	}
#ifndef IRIS_VT_HOST_TEST
	(void)pthread_once(&g_iris_enc_spec_keys_once, iris_enc_init_spec_keys);
	CFStringRef k_enable_hw = g_iris_enc_spec_enable_hw_key != NULL ?
	    g_iris_enc_spec_enable_hw_key : CFSTR("EnableHardwareAcceleratedVideoEncoder");
	CFStringRef k_encoder_id = g_iris_enc_spec_encoder_id_key != NULL ?
	    g_iris_enc_spec_encoder_id_key : CFSTR("EncoderID");
	CFStringRef k_tiled = g_iris_enc_spec_tiled_key != NULL ?
	    g_iris_enc_spec_tiled_key : CFSTR("TiledCompression");
#else
	CFStringRef k_enable_hw = CFSTR("EnableHardwareAcceleratedVideoEncoder");
	CFStringRef k_encoder_id = CFSTR("EncoderID");
	CFStringRef k_tiled = CFSTR("TiledCompression");
#endif

	CFTypeRef en_hw = CFDictionaryGetValue(spec, k_enable_hw);
	if (en_hw != NULL && CFGetTypeID(en_hw) == CFBooleanGetTypeID() &&
	    !CFBooleanGetValue((CFBooleanRef)en_hw)) {
		return false;
	}

	CFTypeRef tiled = CFDictionaryGetValue(spec, k_tiled);
	if (tiled != NULL && CFGetTypeID(tiled) == CFBooleanGetTypeID() &&
	    CFBooleanGetValue((CFBooleanRef)tiled)) {
		/* Route HEIC grid-tile still compression cleanly to VCPHEVC. */
		return false;
	}

	CFTypeRef req_id = CFDictionaryGetValue(spec, k_encoder_id);
	if (req_id != NULL && CFGetTypeID(req_id) == CFStringGetTypeID()) {
		CFStringRef canon_id = (iris_codec == IRIS_CODEC_HEVC) ?
		    IRIS_VT_ENC_ID_HEVC_CANONICAL : IRIS_VT_ENC_ID_H264_CANONICAL;
		CFStringRef legacy_id = (iris_codec == IRIS_CODEC_HEVC) ?
		    IRIS_VT_ENC_ID_HEVC_LEGACY : IRIS_VT_ENC_ID_H264_LEGACY;
		if (!CFEqual(req_id, canon_id) && !CFEqual(req_id, legacy_id)) {
			return false;
		}
	}
	return true;
}

static OSStatus
iris_vt_enc_start_session(CFTypeRef encoder, VTEncoderSessionRef session,
    CMVideoDimensions dimensions, CFDictionaryRef encoder_specification)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(encoder);
	if (enc == NULL || session == NULL) {
		return paramErr;
	}
	if (!iris_enc_spec_allows_hw(encoder_specification, enc->iris_codec)) {
		return kVTCouldNotFindVideoEncoderErr;
	}
	if (!iris_enc_dims_supported(dimensions.width, dimensions.height)) {
		/* Let VideoToolbox fall back to VCPHEVC for 4032x3024 HEIC stills etc. */
		return kVTCouldNotFindVideoEncoderErr;
	}

	pthread_mutex_lock(&enc->lock);
	if (enc->invalidated) {
		pthread_mutex_unlock(&enc->lock);
		return kVTVideoEncoderMalfunctionErr;
	}
	if (enc->hw_opened || iris_enc_pending_any(enc)) {
		iris_enc_pending_abort_all(enc, kVTVideoEncoderMalfunctionErr);
		iris_enc_close_hw_locked(enc);
	}
	iris_enc_release_cf_props_locked(enc);
	enc->session = session;
	enc->width = (uint32_t)dimensions.width;
	enc->height = (uint32_t)dimensions.height;
	enc->fps = 30u;
	enc->bitrate_bps = 0;
	enc->data_rate_limit_bps = 0;
	enc->gop_frames = 0;
	enc->gop_duration_sec = 0.0;
	enc->rc_mode = IRIS_RC_MODE_VBR;
	enc->color_full_range = 0;
	enc->color_space = IRIS_COLOR_SPACE_BT709;
	enc->color_vui_packed = 0;
	enc->cicp_primaries = 1u;
	enc->cicp_transfer = 1u;
	enc->cicp_matrix = 1u;
	enc->is_10bit = false;
	enc->real_time = true;
	enc->allow_reordering = false;
	enc->ioctl_err_logged = false;
	enc->frames_in = 0;
	enc->frames_out = 0;
	enc->total_hw_us = 0;
	enc->max_hw_us = 0;
	enc->first_frame_us = 0;
	enc->last_frame_us = 0;
	iris_enc_pts_guard_init(&enc->pts_guard);
	pthread_mutex_unlock(&enc->lock);

	/* Advertise preferred NV12 8-bit ('420v'/'420f') + P010 10-bit ('x420'/'xf20' for HEVC Main10) */
	int32_t fmts[4] = {
		(int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
		(int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
		(int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
		(int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarFullRange,
	};
	CFIndex nfmts = (enc->iris_codec == IRIS_CODEC_HEVC) ? 4 : 2;
	CFNumberRef fn[4] = { NULL, NULL, NULL, NULL };
	const void *fmt_vals[4] = { NULL, NULL, NULL, NULL };
	bool fmt_ok = true;
	for (CFIndex fi = 0; fi < nfmts; fi++) {
		fn[fi] = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fmts[fi]);
		if (fn[fi] == NULL) {
			fmt_ok = false;
		}
		fmt_vals[fi] = fn[fi];
	}
	CFArrayRef fmt_arr = fmt_ok ?
	    CFArrayCreate(kCFAllocatorDefault, fmt_vals, nfmts, &kCFTypeArrayCallBacks) : NULL;

	int32_t w = dimensions.width;
	int32_t h = dimensions.height;
	int32_t align_val = 128; /* Exact Iris row-stride match for 720p/1080p/4K/portrait NV12 & P010 */
	CFNumberRef cf_w = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &w);
	CFNumberRef cf_h = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &h);
	CFNumberRef cf_align = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &align_val);
	CFDictionaryRef iosurf_props = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus st = memFullErr;
	if (fmt_arr != NULL && cf_w != NULL && cf_h != NULL) {
		const void *pkeys[5];
		const void *pvals[5];
		CFIndex nkeys = 0;
		pkeys[nkeys] = kCVPixelBufferPixelFormatTypeKey; pvals[nkeys++] = fmt_arr;
		pkeys[nkeys] = kCVPixelBufferWidthKey;           pvals[nkeys++] = cf_w;
		pkeys[nkeys] = kCVPixelBufferHeightKey;          pvals[nkeys++] = cf_h;
		if (cf_align != NULL) {
			pkeys[nkeys] = IRIS_ENC_PB_ALIGN_KEY;
			pvals[nkeys++] = cf_align;
		}
		if (iosurf_props != NULL) {
			pkeys[nkeys] = kCVPixelBufferIOSurfacePropertiesKey;
			pvals[nkeys++] = iosurf_props;
		}
		CFDictionaryRef pb_attrs = CFDictionaryCreate(kCFAllocatorDefault, pkeys, pvals, nkeys,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		if (pb_attrs != NULL) {
			st = VTEncoderSessionSetPixelBufferAttributes(session, pb_attrs);
			CFRelease(pb_attrs);
		}
	}
	if (iosurf_props) CFRelease(iosurf_props);
	if (cf_align) CFRelease(cf_align);
	if (cf_w) CFRelease(cf_w);
	if (cf_h) CFRelease(cf_h);
	if (fmt_arr) CFRelease(fmt_arr);
	for (CFIndex fi = 0; fi < nfmts; fi++) {
		if (fn[fi]) CFRelease(fn[fi]);
	}
	if (st != noErr) {
		pthread_mutex_lock(&enc->lock);
		enc->session = NULL;
		pthread_mutex_unlock(&enc->lock);
	}
	return st;
}

static OSStatus
iris_vt_enc_copy_supported_properties(CFTypeRef encoder, CFDictionaryRef *out_props)
{
	(void)encoder;
	if (out_props == NULL) {
		return paramErr;
	}
	CFMutableDictionaryRef dict = CFDictionaryCreateMutable(kCFAllocatorDefault, 32,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (dict == NULL) {
		return memFullErr;
	}
	const void *rw_k[1] = { kVTPropertyReadWriteStatusKey };
	const void *rw_v[1] = { kVTPropertyReadWriteStatus_ReadWrite };
	CFDictionaryRef rw_desc = CFDictionaryCreate(kCFAllocatorDefault, rw_k, rw_v, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	const void *ro_v[1] = { kVTPropertyReadWriteStatus_ReadOnly };
	CFDictionaryRef ro_desc = CFDictionaryCreate(kCFAllocatorDefault, rw_k, ro_v, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

	const CFStringRef rw_keys[] = {
		kVTCompressionPropertyKey_AverageBitRate,
		CFSTR("ConstantBitRate"),
		kVTCompressionPropertyKey_DataRateLimits,
		kVTCompressionPropertyKey_ExpectedFrameRate,
		kVTCompressionPropertyKey_MaxKeyFrameInterval,
		kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
		kVTCompressionPropertyKey_ProfileLevel,
		kVTCompressionPropertyKey_RealTime,
		kVTCompressionPropertyKey_AllowFrameReordering,
		kVTCompressionPropertyKey_AllowTemporalCompression,
		kVTCompressionPropertyKey_Quality,
		kVTCompressionPropertyKey_ColorPrimaries,
		kVTCompressionPropertyKey_TransferFunction,
		kVTCompressionPropertyKey_YCbCrMatrix,
		CFSTR("MasteringDisplayColorVolume"),
		CFSTR("ContentLightLevelInfo"),
		/*
		 * HDRMetadataInsertionMode & PreserveDynamicHDRMetadata are owned by VideoToolbox
		 * (matching stock 23G90 VCPHEVC.videocodec), not declared by the codec plugin.
		 */
		kVTCompressionPropertyKey_CleanAperture,
		kVTCompressionPropertyKey_PixelAspectRatio,
		kVTCompressionPropertyKey_H264EntropyMode,
		kVTCompressionPropertyKey_BaseLayerFrameRate,
		kVTCompressionPropertyKey_MaxFrameDelayCount,
		kVTCompressionPropertyKey_MoreFramesBeforeStart,
		kVTCompressionPropertyKey_MoreFramesAfterEnd,
		kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
		kVTCompressionPropertyKey_MaximizePowerEfficiency,
	};
	for (size_t i = 0; i < sizeof(rw_keys) / sizeof(rw_keys[0]); i++) {
		CFDictionarySetValue(dict, rw_keys[i], rw_desc);
	}
	CFDictionarySetValue(dict, CFSTR("UsingHardwareAcceleratedVideoEncoder"), ro_desc);
	CFDictionarySetValue(dict, CFSTR("EncoderID"), ro_desc);
	CFDictionarySetValue(dict, kVTCompressionPropertyKey_NumberOfPendingFrames, ro_desc);

	if (rw_desc) CFRelease(rw_desc);
	if (ro_desc) CFRelease(ro_desc);
	*out_props = dict;
	return noErr;
}

struct iris_set_props_ctx {
	struct iris_vt_encoder *enc;
};

static void
iris_set_props_applier(const void *key, const void *value, void *context)
{
	struct iris_set_props_ctx *ctx = (struct iris_set_props_ctx *)context;
	if (key != NULL && CFGetTypeID(key) == CFStringGetTypeID()) {
		(void)iris_vt_enc_apply_property_locked(ctx->enc, (CFStringRef)key, (CFTypeRef)value);
	}
}

static OSStatus
iris_vt_enc_set_properties(CFTypeRef encoder, CFDictionaryRef props)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(encoder);
	if (enc == NULL || !enc->lock_init) {
		return paramErr;
	}
	if (props == NULL) {
		return noErr;
	}
	pthread_mutex_lock(&enc->lock);
	if (enc->invalidated) {
		pthread_mutex_unlock(&enc->lock);
		return kVTVideoEncoderMalfunctionErr;
	}
	struct iris_set_props_ctx ctx = { enc };
	CFDictionaryApplyFunction(props, iris_set_props_applier, &ctx);
	pthread_mutex_unlock(&enc->lock);
	return noErr;
}

static OSStatus
iris_vt_enc_prepare_to_encode_frames(CFTypeRef encoder)
{
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(encoder);
	if (enc == NULL || !enc->lock_init) {
		return paramErr;
	}
	pthread_mutex_lock(&enc->lock);
	OSStatus st = enc->invalidated ? kVTVideoEncoderMalfunctionErr : iris_enc_ensure_hw_open_locked(enc);
	pthread_mutex_unlock(&enc->lock);
	return st;
}

static void
iris_vt_adopt_pixel_buffer_attachments_locked(struct iris_vt_encoder *enc,
    CVImageBufferRef image_buffer)
{
	bool color_changed = false;
	if (enc->color_primaries == NULL) {
		CFTypeRef v = CVBufferCopyAttachment(image_buffer, CFSTR("CVImageBufferColorPrimaries"), NULL);
		if (v != NULL) {
			if (CFGetTypeID(v) == CFStringGetTypeID()) {
				enc->color_primaries = (CFStringRef)v;
				color_changed = true;
			} else {
				CFRelease(v);
			}
		}
	}
	if (enc->transfer_function == NULL) {
		CFTypeRef v = CVBufferCopyAttachment(image_buffer, CFSTR("CVImageBufferTransferFunction"), NULL);
		if (v != NULL) {
			if (CFGetTypeID(v) == CFStringGetTypeID()) {
				enc->transfer_function = (CFStringRef)v;
				color_changed = true;
			} else {
				CFRelease(v);
			}
		}
	}
	if (enc->ycbcr_matrix == NULL) {
		CFTypeRef v = CVBufferCopyAttachment(image_buffer, CFSTR("CVImageBufferYCbCrMatrix"), NULL);
		if (v != NULL) {
			if (CFGetTypeID(v) == CFStringGetTypeID()) {
				enc->ycbcr_matrix = (CFStringRef)v;
				color_changed = true;
			} else {
				CFRelease(v);
			}
		}
	}
	if (enc->mastering_display == NULL) {
		CFTypeRef v = CVBufferCopyAttachment(image_buffer, CFSTR("MasteringDisplayColorVolume"), NULL);
		if (v != NULL) {
			if (CFGetTypeID(v) == CFDataGetTypeID() &&
			    iris_enc_cfdata_exact_len((CFDataRef)v, IRIS_W17_HDR_MDCV_BYTES)) {
				enc->mastering_display = (CFDataRef)v;
			} else {
				CFRelease(v);
			}
		}
	}
	if (enc->content_light_level == NULL) {
		CFTypeRef v = CVBufferCopyAttachment(image_buffer, CFSTR("ContentLightLevelInfo"), NULL);
		if (v != NULL) {
			if (CFGetTypeID(v) == CFDataGetTypeID() &&
			    iris_enc_cfdata_exact_len((CFDataRef)v, IRIS_W17_HDR_CLLI_BYTES)) {
				enc->content_light_level = (CFDataRef)v;
			} else {
				CFRelease(v);
			}
		}
	}
	if (color_changed) {
		iris_vt_refresh_color_space_locked(enc);
	}
}

static OSStatus
iris_vt_enc_encode_frame(CFTypeRef encoder, VTEncodeFrameRef frame_ref,
    CVImageBufferRef image_buffer, const CMTime *pts, const CMTime *duration,
    CFDictionaryRef frame_properties, VTEncodeInfoFlags *info_flags_out)
{
	if (info_flags_out != NULL) {
		*info_flags_out = 0;
	}
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(encoder);
	if (enc == NULL || !enc->lock_init || frame_ref == NULL || image_buffer == NULL) {
		return paramErr;
	}

	OSStatus status = noErr;
	pthread_mutex_lock(&enc->lock);
	if (enc->invalidated || enc->session == NULL) {
		status = kVTVideoEncoderMalfunctionErr;
		goto failed_emit;
	}

	OSType pf = CVPixelBufferGetPixelFormatType(image_buffer);
	bool is_nv12_8 = (pf == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
	    pf == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange);
	bool is_p010_10 = (pf == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
	    pf == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange);
	if (!is_nv12_8 && !(is_p010_10 && enc->iris_codec == IRIS_CODEC_HEVC)) {
		iris_enc_log("iris_vt_enc[%d]: unsupported pixel format 0x%08x (codec=%u)\n",
		    getpid(), (unsigned)pf, enc->iris_codec);
		status = paramErr;
		goto failed_emit;
	}
	uint32_t want_full_range = (pf == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange ||
	    pf == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange) ? 1u : 0u;
	bool want_10bit = is_p010_10;
	size_t pb_w = CVPixelBufferGetWidth(image_buffer);
	size_t pb_h = CVPixelBufferGetHeight(image_buffer);
	if ((pb_w != 0u && pb_w < (size_t)enc->width) || (pb_h != 0u && pb_h < (size_t)enc->height)) {
		iris_enc_log("iris_vt_enc[%d]: pixel buffer %zux%zu smaller than session %ux%u\n",
		    getpid(), pb_w, pb_h, enc->width, enc->height);
		status = paramErr;
		goto failed_emit;
	}
	if (enc->hw_opened && enc->frames_in > 0 && enc->is_10bit != want_10bit) {
		iris_enc_log("iris_vt_enc[%d]: mid-stream bit-depth switch %u -> %u rejected\n",
		    getpid(), enc->is_10bit ? 10u : 8u, want_10bit ? 10u : 8u);
		status = paramErr;
		goto failed_emit;
	}
	if (enc->frames_in == 0) {
		iris_vt_adopt_pixel_buffer_attachments_locked(enc, image_buffer);
	}
	if (enc->hw_opened && enc->frames_in == 0 &&
	    (enc->color_full_range != want_full_range || enc->is_10bit != want_10bit)) {
		iris_enc_close_hw_locked(enc);
	}
	if (!enc->hw_opened) {
		enc->color_full_range = want_full_range;
		if (enc->is_10bit != want_10bit && enc->profile_level != NULL) {
			CFRelease(enc->profile_level);
			enc->profile_level = NULL;
		}
		enc->is_10bit = want_10bit;
		status = iris_enc_ensure_hw_open_locked(enc);
		if (status != noErr) {
			goto failed_emit;
		}
	}

	bool force_kf = false;
	if (frame_properties != NULL) {
		CFTypeRef v = CFDictionaryGetValue(frame_properties, kVTEncodeFrameOptionKey_ForceKeyFrame);
		if (v != NULL) {
			if (CFGetTypeID(v) == CFBooleanGetTypeID()) {
				force_kf = CFBooleanGetValue((CFBooleanRef)v) ? true : false;
			} else {
				double num = 0.0;
				if (iris_cf_number_to_double(v, &num) && num != 0.0) {
					force_kf = true;
				}
			}
		}
	}

	if (CVPixelBufferLockBaseAddress(image_buffer, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) {
		status = kVTVideoEncoderMalfunctionErr;
		goto failed_emit;
	}
	void *y_ptr = CVPixelBufferGetBaseAddressOfPlane(image_buffer, 0);
	void *uv_ptr = CVPixelBufferGetBaseAddressOfPlane(image_buffer, 1);
	size_t y_stride = CVPixelBufferGetBytesPerRowOfPlane(image_buffer, 0);
	size_t uv_stride = CVPixelBufferGetBytesPerRowOfPlane(image_buffer, 1);
	size_t min_stride = is_p010_10 ? (size_t)enc->width * 2u : (size_t)enc->width;
	bool planes_ok = true;
#ifndef IRIS_VT_HOST_TEST
	if (CVPixelBufferGetPlaneCount(image_buffer) < 2u ||
	    CVPixelBufferGetHeightOfPlane(image_buffer, 0) < (size_t)enc->height ||
	    CVPixelBufferGetHeightOfPlane(image_buffer, 1) < (size_t)((enc->height + 1u) / 2u)) {
		planes_ok = false;
	}
#endif
	if (!planes_ok || y_ptr == NULL || uv_ptr == NULL || y_ptr == uv_ptr ||
	    y_stride < min_stride || uv_stride < min_stride ||
	    y_stride > IRIS_VT_ENC_MAX_PLANE_STRIDE || uv_stride > IRIS_VT_ENC_MAX_PLANE_STRIDE ||
	    (is_p010_10 && ((y_stride & 1u) != 0u || (uv_stride & 1u) != 0u))) {
		CVPixelBufferUnlockBaseAddress(image_buffer, kCVPixelBufferLock_ReadOnly);
		status = paramErr;
		goto failed_emit;
	}

	uint64_t tag = ++enc->next_tag;
	if (tag == 0) {
		tag = ++enc->next_tag;
	}
	if (!iris_enc_pending_push(enc, tag, frame_ref, pts, duration)) {
		CVPixelBufferUnlockBaseAddress(image_buffer, kCVPixelBufferLock_ReadOnly);
		status = kVTVideoEncoderMalfunctionErr;
		goto failed_emit;
	}
	if (enc->frames_in == 0) {
		enc->first_frame_us = iris_enc_now_us();
	}
	enc->frames_in++;

	struct iris_encode_frame ef;
	memset(&ef, 0, sizeof(ef));
	ef.session_id = enc->session_id;
	ef.flags = force_kf ? IRIS_ENC_FLAG_FORCE_KEYFRAME : 0u;
	ef.in_user_y = (uint64_t)(uintptr_t)y_ptr;
	ef.in_user_uv = (uint64_t)(uintptr_t)uv_ptr;
	ef.in_y_stride = (uint32_t)y_stride;
	ef.in_uv_stride = (uint32_t)uv_stride;
	ef.in_tag = tag;
	ef.out_user_addr = (uint64_t)(uintptr_t)enc->annexb_buf;
	ef.out_capacity = (uint32_t)enc->buf_cap;

	int rc = iris_enc_sys_ioctl(enc->fd, IRIS_IOC_ENCODE_FRAME, &ef);
	int io_err = rc != 0 ? errno : 0;
	CVPixelBufferUnlockBaseAddress(image_buffer, kCVPixelBufferLock_ReadOnly);

	if (rc != 0) {
		if (!enc->ioctl_err_logged) {
			enc->ioctl_err_logged = true;
			iris_enc_log("iris_vt_enc[%d]: ENCODE_FRAME failed rc=%d errno=%d sid=%u\n",
			    getpid(), rc, io_err, enc->session_id);
		}
		if (iris_enc_errno_is_terminal(io_err)) {
			/* Terminal device/fd fault: release kernel DMA + RPMh vote immediately. */
			iris_enc_pending_abort_all(enc, kVTVideoEncoderMalfunctionErr);
			iris_enc_close_hw_locked(enc);
			if (info_flags_out != NULL) {
				*info_flags_out |= kVTEncodeInfo_FrameDropped;
			}
			pthread_mutex_unlock(&enc->lock);
			return kVTVideoEncoderMalfunctionErr;
		}
		struct iris_enc_pending_frame dropped;
		if (iris_enc_pending_pop(enc, tag, &dropped)) {
			status = kVTVideoEncoderMalfunctionErr;
			goto failed_emit;
		}
		pthread_mutex_unlock(&enc->lock);
		return kVTVideoEncoderMalfunctionErr;
	}

	bool emitted = false;
	if ((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0) {
		status = iris_enc_emit_output_locked(enc, &ef);
		emitted = true;
	} else if (info_flags_out != NULL) {
		*info_flags_out |= kVTEncodeInfo_Asynchronous;
	}
	/*
	 * Wave 22: only poll extra bitstream packets when a frame was emitted AND either >1
	 * pending frames remain (burst) or the current frame returned synchronously ahead of
	 * an older pending slot. Eliminates 1 wasted POLL ioctl per steady-state Stage-2 frame.
	 */
	uint32_t pending_rem = iris_enc_pending_count(enc);
	bool more_ready = (ef.flags & IRIS_ENC_OUT_MORE_READY) != 0u;
	bool run_extra_poll = emitted &&
	    (more_ready || pending_rem > 1u ||
	     (pending_rem == 1u && (ef.out_tag == tag || force_kf)));
	for (uint32_t p = 0; run_extra_poll && p < 8u && status == noErr && !enc->invalidated &&
	    enc->hw_opened && enc->fd >= 0 && enc->session_id != 0 && iris_enc_pending_any(enc); p++) {
		struct iris_encode_frame pf_req;
		memset(&pf_req, 0, sizeof(pf_req));
		pf_req.session_id = enc->session_id;
		pf_req.flags = IRIS_ENC_FLAG_POLL;
		pf_req.out_user_addr = (uint64_t)(uintptr_t)enc->annexb_buf;
		pf_req.out_capacity = (uint32_t)enc->buf_cap;
		if (iris_enc_sys_ioctl(enc->fd, IRIS_IOC_ENCODE_FRAME, &pf_req) != 0) {
			int poll_err = errno;
			if (iris_enc_errno_is_terminal(poll_err)) {
				status = kVTVideoEncoderMalfunctionErr;
				iris_enc_pending_abort_all(enc, status);
				iris_enc_close_hw_locked(enc);
			}
			break;
		}
		if ((pf_req.flags & IRIS_ENC_OUT_ENCODED) != 0 && pf_req.out_len > 0) {
			status = iris_enc_emit_output_locked(enc, &pf_req);
		} else {
			break;
		}
	}

	pthread_mutex_unlock(&enc->lock);
	return status;

failed_emit:
	(void)iris_enc_emit_unlocked(enc, frame_ref, status, kVTEncodeInfo_FrameDropped, NULL);
	if (info_flags_out != NULL) {
		*info_flags_out |= kVTEncodeInfo_FrameDropped;
	}
	pthread_mutex_unlock(&enc->lock);
	return status;
}

static OSStatus
iris_vt_enc_complete_frames(CFTypeRef encoder, const CMTime *until_pts)
{
	(void)until_pts;
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(encoder);
	if (enc == NULL || !enc->lock_init) {
		return paramErr;
	}
	pthread_mutex_lock(&enc->lock);
	OSStatus status = noErr;
	if (enc->invalidated) {
		pthread_mutex_unlock(&enc->lock);
		return kVTVideoEncoderMalfunctionErr;
	}

	if (enc->hw_opened && enc->fd >= 0 && enc->session_id != 0 && iris_enc_pending_any(enc)) {
		for (uint32_t step = 0; step < IRIS_VT_ENC_PENDING_MAX + 2u; step++) {
			if (enc->invalidated || !enc->hw_opened || enc->fd < 0 || enc->session_id == 0) {
				status = kVTVideoEncoderMalfunctionErr;
				break;
			}
			struct iris_encode_frame ef;
			memset(&ef, 0, sizeof(ef));
			ef.session_id = enc->session_id;
			ef.flags = IRIS_ENC_FLAG_DRAIN;
			ef.out_user_addr = (uint64_t)(uintptr_t)enc->annexb_buf;
			ef.out_capacity = (uint32_t)enc->buf_cap;

			int rc = iris_enc_sys_ioctl(enc->fd, IRIS_IOC_ENCODE_FRAME, &ef);
			if (rc != 0) {
				int drain_err = errno;
				status = kVTVideoEncoderMalfunctionErr;
				if (iris_enc_errno_is_terminal(drain_err)) {
					iris_enc_pending_abort_all(enc, status);
					iris_enc_close_hw_locked(enc);
				}
				break;
			}
			if ((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0) {
				status = iris_enc_emit_output_locked(enc, &ef);
				if (status != noErr) {
					break;
				}
			}
			if ((ef.flags & IRIS_ENC_OUT_EOS) != 0) {
				break;
			}
		}
	}

	if (!enc->invalidated && iris_enc_pending_any(enc)) {
		if (status == noErr) {
			status = kVTVideoEncoderMalfunctionErr;
		}
		iris_enc_pending_abort_all(enc, status);
	}

	pthread_mutex_unlock(&enc->lock);
	return status;
}

/* ---- VTable & Registration ------------------------------------------------------------------ */

static const struct iris_cm_base_class g_iris_enc_base_class = {
	.version = 1,
	.derived_storage_size = sizeof(struct iris_vt_encoder),
	.initialize = NULL,
	.invalidate = iris_vt_enc_invalidate,
	.finalize = iris_vt_enc_finalize,
	.copy_debug_description = iris_vt_enc_copy_debug_desc,
	.copy_property = iris_vt_enc_copy_property,
	.set_property = iris_vt_enc_set_property,
	.equal = NULL,
	.hash = NULL,
};

static const struct iris_vt_encoder_class g_iris_enc_derived_class = {
	.version = 3,
	.start_session = iris_vt_enc_start_session,
	.encode_frame = iris_vt_enc_encode_frame,
	.complete_frames = iris_vt_enc_complete_frames,
	.copy_supported_properties = iris_vt_enc_copy_supported_properties,
	.set_properties = iris_vt_enc_set_properties,
	.slot_30 = NULL,
	.prepare_to_encode_frames = iris_vt_enc_prepare_to_encode_frames,
	.begin_pass = NULL,
	.end_pass = NULL,
};

static const struct iris_cm_enc_vtable g_iris_enc_vtable = {
	.reserved = 0,
	.base_class = &g_iris_enc_base_class,
	.derived_class = &g_iris_enc_derived_class,
};

static OSStatus
iris_encoder_create_instance(CMVideoCodecType codec_type, CFAllocatorRef allocator,
    CFTypeRef *out_encoder)
{
	if (out_encoder == NULL) {
		return paramErr;
	}
	*out_encoder = NULL;

	uint32_t iris_codec = 0;
	if (codec_type == kCMVideoCodecType_HEVC) {
		iris_codec = IRIS_CODEC_HEVC;
	} else if (codec_type == kCMVideoCodecType_H264) {
		iris_codec = IRIS_CODEC_H264;
	} else {
		return kVTCouldNotFindVideoEncoderErr;
	}

	CFTypeRef obj = NULL;
	CFTypeID class_id = VTVideoEncoderGetClassID();
	OSStatus status = CMDerivedObjectCreate(allocator, &g_iris_enc_vtable, class_id, &obj);
	if (status != noErr || obj == NULL) {
		return status != noErr ? status : memFullErr;
	}

	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	memset(enc, 0, sizeof(*enc));
	pthread_mutex_init(&enc->lock, NULL);
	enc->lock_init = true;
	if (pthread_cond_init(&enc->emit_done_cond, NULL) == 0) {
		enc->cond_init = true;
	}
	enc->codec = codec_type;
	enc->iris_codec = iris_codec;
	enc->fd = -1;
	*out_encoder = obj;
	return noErr;
}

static inline bool
iris_enc_bootarg_has_token(const char *args, const char *tok)
{
	if (args == NULL || tok == NULL || tok[0] == '\0') {
		return false;
	}
	size_t tlen = strlen(tok);
	const char *p = args;
	while ((p = strstr(p, tok)) != NULL) {
		bool left_ok = (p == args || p[-1] == ' ' || p[-1] == '\t');
		char rc = p[tlen];
		bool right_ok = (rc == '\0' || rc == ' ' || rc == '\t' || rc == '\n' || rc == '\r');
		if (left_ok && right_ok) {
			return true;
		}
		p += tlen;
	}
	return false;
}

static bool
iris_enc_boot_arg_disabled(void)
{
	const char *env = getenv("REDWOOD_IRIS_ENC");
	if (env != NULL && strcmp(env, "0") == 0) {
		return true;
	}
#ifndef IRIS_VT_HOST_TEST
	char args[1024];
	size_t len = sizeof(args) - 1u;
	memset(args, 0, sizeof(args));
	if (sysctlbyname("kern.bootargs", args, &len, NULL, 0) == 0 && len > 0) {
		args[len < sizeof(args) ? len : sizeof(args) - 1u] = '\0';
		if (iris_enc_bootarg_has_token(args, "iris_enc=0") ||
		    iris_enc_bootarg_has_token(args, "iris_hw=0")) {
			return true;
		}
	}
#endif
	return false;
}

static void
iris_register_encoders_once(void)
{
	if (iris_enc_boot_arg_disabled()) {
		iris_enc_log("iris_vt_enc[%d]: disabled by REDWOOD_IRIS_ENC=0 / iris_enc=0 / iris_hw=0\n",
		    getpid());
		return;
	}
	int fd = iris_enc_sys_open("/dev/redwood-iris", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		iris_enc_log("iris_vt_enc[%d]: /dev/redwood-iris unavailable (errno=%d); using software encoder\n",
		    getpid(), errno);
		return;
	}
	struct iris_device_info info;
	memset(&info, 0, sizeof(info));
	int rc = iris_enc_sys_ioctl(fd, IRIS_IOC_GET_INFO, &info);
	(void)iris_enc_sys_close(fd);
	if (rc != 0 ||
	    (info.flags & (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_ENCODER)) !=
	    (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_ENCODER)) {
		iris_enc_log("iris_vt_enc[%d]: VPU encoder unavailable (rc=%d flags=0x%x); keeping VCPHEVC\n",
		    getpid(), rc, info.flags);
		return;
	}

	CFStringRef *k_id = NULL;
	CFStringRef *k_name = NULL;
	CFStringRef *k_disp = NULL;
	CFStringRef *k_cname = NULL;
	CFStringRef *k_list_hw = NULL;
	CFStringRef *k_hw = NULL;
	CFStringRef *k_pv = NULL;
	CFStringRef *k_sbx = NULL;
	CFStringRef *k_rating = NULL;
	CFStringRef *k_qrating = NULL;
	CFStringRef *k_list_perf = NULL;
	CFStringRef *k_list_qual = NULL;
	CFStringRef *k_inst_lim = NULL;
	CFStringRef *k_list_inst = NULL;
	CFStringRef *k_list_reord = NULL;
	CFStringRef *k_mpass = NULL;
	CFStringRef *k_list_mpass = NULL;
	CFStringRef *k_tiled = NULL;
	CFStringRef *k_profs = NULL;
#if !defined(IRIS_VT_HOST_TEST)
	void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
	    RTLD_LAZY | RTLD_NOLOAD);
	if (vt == NULL) {
		vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
		    RTLD_LAZY | RTLD_LOCAL);
	}
	if (vt == NULL) {
		iris_enc_log("iris_vt_enc[%d]: VideoToolbox dlopen failed\n", getpid());
		return;
	}
#define IRIS_ENC_RESOLVE_SYM(sym) ((CFStringRef *)dlsym(vt, (sym)))
#elif defined(IRIS_VT_ENC_W21_HOST_TEST)
#define IRIS_ENC_RESOLVE_SYM(sym) iris_enc_w21_dlsym(sym)
#endif
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_ENC_W21_HOST_TEST)
	k_id = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_EncoderID");
	k_name = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_EncoderName");
	k_disp = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_DisplayName");
	k_cname = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_CodecName");
	k_list_hw = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_IsHardwareAccelerated");
	k_hw = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_IsHardwareAccelerated");
	k_pv = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_IsParavirtualizationAware");
	k_sbx = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_AllowSandboxedEncode");
	k_rating = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_Rating");
	k_qrating = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_QualityRating");
	k_list_perf = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_PerformanceRating");
	k_list_qual = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_QualityRating");
	k_inst_lim = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_InstanceLimit");
	k_list_inst = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_InstanceLimit");
	k_list_reord = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_SupportsFrameReordering");
	k_mpass = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_SupportsMultiPass");
	k_list_mpass = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderList_SupportsMultiPass");
	k_tiled = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoder_SupportsTiledCompression");
	k_profs = IRIS_ENC_RESOLVE_SYM("kVTVideoEncoderInfo_SupportedProfileArray");
#undef IRIS_ENC_RESOLVE_SYM
#endif

	int32_t rating = 500;
	int32_t qrating = 100;
	int32_t inst_limit = 4;
	int32_t hevc_main_profile = 1;
	int32_t hevc_main10_profile = 2;
	int32_t avc_base_profile = 66;
	int32_t avc_main_profile = 77;
	int32_t avc_high_profile = 100;
	CFNumberRef cf_rating = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &rating);
	CFNumberRef cf_qrating = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &qrating);
	CFNumberRef cf_inst_limit = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &inst_limit);
	CFNumberRef cf_hevc_prof = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &hevc_main_profile);
	CFNumberRef cf_hevc_prof10 = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &hevc_main10_profile);
	const void *hevc_prof_vals[2] = { cf_hevc_prof, cf_hevc_prof10 };
	CFIndex hevc_prof_cnt = ((info.flags & IRIS_INFO_HEVC_MAIN10) != 0 && cf_hevc_prof10 != NULL) ? 2 : 1;
	CFArrayRef cf_hevc_profs = cf_hevc_prof != NULL ?
	    CFArrayCreate(kCFAllocatorDefault, hevc_prof_vals, hevc_prof_cnt, &kCFTypeArrayCallBacks) : NULL;
	CFNumberRef cf_avc_b = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &avc_base_profile);
	CFNumberRef cf_avc_m = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &avc_main_profile);
	CFNumberRef cf_avc_h = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &avc_high_profile);
	const void *avc_prof_vals[3] = { cf_avc_b, cf_avc_m, cf_avc_h };
	CFArrayRef cf_avc_profs = (cf_avc_b != NULL && cf_avc_m != NULL && cf_avc_h != NULL) ?
	    CFArrayCreate(kCFAllocatorDefault, avc_prof_vals, 3, &kCFTypeArrayCallBacks) : NULL;

	OSStatus s_hevc = noErr, s_avc = noErr;
	if ((info.codecs_mask & IRIS_CODEC_MASK_HEVC) != 0) {
		CFMutableDictionaryRef d = CFDictionaryCreateMutable(kCFAllocatorDefault, 24,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		if (d != NULL) {
			if (k_id && *k_id) CFDictionarySetValue(d, *k_id, IRIS_VT_ENC_ID_HEVC_CANONICAL);
			CFDictionarySetValue(d, CFSTR("CMClassImplementationID"),
			    IRIS_VT_ENC_ID_HEVC_CANONICAL);
			if (k_name && *k_name) CFDictionarySetValue(d, *k_name, CFSTR("HEVC (Qualcomm Iris VPU 3.5)"));
			if (k_disp && *k_disp) CFDictionarySetValue(d, *k_disp, CFSTR("HEVC (Qualcomm Iris VPU 3.5)"));
			if (k_cname && *k_cname) CFDictionarySetValue(d, *k_cname, CFSTR("HEVC"));
			if (k_list_hw && *k_list_hw) CFDictionarySetValue(d, *k_list_hw, kCFBooleanTrue);
			if (k_hw && *k_hw) CFDictionarySetValue(d, *k_hw, kCFBooleanTrue);
			if (k_pv && *k_pv) CFDictionarySetValue(d, *k_pv, kCFBooleanTrue);
			if (k_sbx && *k_sbx) CFDictionarySetValue(d, *k_sbx, kCFBooleanTrue);
			if (k_rating && *k_rating && cf_rating) CFDictionarySetValue(d, *k_rating, cf_rating);
			if (k_qrating && *k_qrating && cf_qrating) CFDictionarySetValue(d, *k_qrating, cf_qrating);
			if (k_list_perf && *k_list_perf && cf_rating) CFDictionarySetValue(d, *k_list_perf, cf_rating);
			if (k_list_qual && *k_list_qual && cf_qrating) CFDictionarySetValue(d, *k_list_qual, cf_qrating);
			if (k_inst_lim && *k_inst_lim && cf_inst_limit) CFDictionarySetValue(d, *k_inst_lim, cf_inst_limit);
			if (k_list_inst && *k_list_inst && cf_inst_limit) CFDictionarySetValue(d, *k_list_inst, cf_inst_limit);
			if (k_list_reord && *k_list_reord) CFDictionarySetValue(d, *k_list_reord, kCFBooleanFalse);
			if (k_mpass && *k_mpass) CFDictionarySetValue(d, *k_mpass, kCFBooleanFalse);
			if (k_list_mpass && *k_list_mpass) CFDictionarySetValue(d, *k_list_mpass, kCFBooleanFalse);
			if (k_tiled && *k_tiled) CFDictionarySetValue(d, *k_tiled, kCFBooleanFalse);
			if (k_profs && *k_profs && cf_hevc_profs) CFDictionarySetValue(d, *k_profs, cf_hevc_profs);
			s_hevc = VTRegisterVideoEncoderWithInfo(kCMVideoCodecType_HEVC, d,
			    iris_encoder_create_instance);
			CFRelease(d);
		}
	}
	if ((info.codecs_mask & IRIS_CODEC_MASK_H264) != 0) {
		CFMutableDictionaryRef d = CFDictionaryCreateMutable(kCFAllocatorDefault, 24,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		if (d != NULL) {
			if (k_id && *k_id) CFDictionarySetValue(d, *k_id, IRIS_VT_ENC_ID_H264_CANONICAL);
			CFDictionarySetValue(d, CFSTR("CMClassImplementationID"),
			    IRIS_VT_ENC_ID_H264_CANONICAL);
			if (k_name && *k_name) CFDictionarySetValue(d, *k_name, CFSTR("H.264 (Qualcomm Iris VPU 3.5)"));
			if (k_disp && *k_disp) CFDictionarySetValue(d, *k_disp, CFSTR("H.264 (Qualcomm Iris VPU 3.5)"));
			if (k_cname && *k_cname) CFDictionarySetValue(d, *k_cname, CFSTR("H.264"));
			if (k_list_hw && *k_list_hw) CFDictionarySetValue(d, *k_list_hw, kCFBooleanTrue);
			if (k_hw && *k_hw) CFDictionarySetValue(d, *k_hw, kCFBooleanTrue);
			if (k_pv && *k_pv) CFDictionarySetValue(d, *k_pv, kCFBooleanTrue);
			if (k_sbx && *k_sbx) CFDictionarySetValue(d, *k_sbx, kCFBooleanTrue);
			if (k_rating && *k_rating && cf_rating) CFDictionarySetValue(d, *k_rating, cf_rating);
			if (k_qrating && *k_qrating && cf_qrating) CFDictionarySetValue(d, *k_qrating, cf_qrating);
			if (k_list_perf && *k_list_perf && cf_rating) CFDictionarySetValue(d, *k_list_perf, cf_rating);
			if (k_list_qual && *k_list_qual && cf_qrating) CFDictionarySetValue(d, *k_list_qual, cf_qrating);
			if (k_inst_lim && *k_inst_lim && cf_inst_limit) CFDictionarySetValue(d, *k_inst_lim, cf_inst_limit);
			if (k_list_inst && *k_list_inst && cf_inst_limit) CFDictionarySetValue(d, *k_list_inst, cf_inst_limit);
			if (k_list_reord && *k_list_reord) CFDictionarySetValue(d, *k_list_reord, kCFBooleanFalse);
			if (k_mpass && *k_mpass) CFDictionarySetValue(d, *k_mpass, kCFBooleanFalse);
			if (k_list_mpass && *k_list_mpass) CFDictionarySetValue(d, *k_list_mpass, kCFBooleanFalse);
			if (k_tiled && *k_tiled) CFDictionarySetValue(d, *k_tiled, kCFBooleanFalse);
			if (k_profs && *k_profs && cf_avc_profs) CFDictionarySetValue(d, *k_profs, cf_avc_profs);
			s_avc = VTRegisterVideoEncoderWithInfo(kCMVideoCodecType_H264, d,
			    iris_encoder_create_instance);
			CFRelease(d);
		}
	}
	if (cf_avc_profs) CFRelease(cf_avc_profs);
	if (cf_avc_h) CFRelease(cf_avc_h);
	if (cf_avc_m) CFRelease(cf_avc_m);
	if (cf_avc_b) CFRelease(cf_avc_b);
	if (cf_hevc_profs) CFRelease(cf_hevc_profs);
	if (cf_hevc_prof10) CFRelease(cf_hevc_prof10);
	if (cf_hevc_prof) CFRelease(cf_hevc_prof);
	if (cf_inst_limit) CFRelease(cf_inst_limit);
	if (cf_qrating) CFRelease(cf_qrating);
	if (cf_rating) CFRelease(cf_rating);
#ifdef IRIS_VT_HOST_TEST
	const char *pname = "host-test";
#else
	const char *pname = getprogname();
#endif
	iris_enc_log("iris_vt_enc[%s:%d]: registered SM8750 Iris VPU v3.5 HW encoders (hvc1=%d avc1=%d main10=%u rating=500 perf=500 lim=4 fw=%uB)\n",
	    (pname != NULL && pname[0] != '\0') ? pname : "?", getpid(),
	    (int)s_hevc, (int)s_avc, (info.flags & IRIS_INFO_HEVC_MAIN10) != 0 ? 1u : 0u, info.fw_size);
}

__attribute__((visibility("default")))
void
nx789j_vt_register_encoders(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
#ifdef IRIS_VT_HOST_TEST
	(void)once;
	iris_register_encoders_once();
#else
	pthread_once(&once, iris_register_encoders_once);
#endif
}

#ifndef IRIS_VT_PLUGIN_BUILD
__attribute__((visibility("default")))
void
nx789j_register_iris_video_encoders(void)
{
	nx789j_vt_register_encoders();
}
#endif

#endif /* !IRIS_VT_HOST_TEST || IRIS_VT_ENC_LIFECYCLE_HOST_TEST */
